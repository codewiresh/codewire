//! The screens `credentials connect` shows, the same in both placements, as
//! the owner approved them (private-docs
//! `designs/2026-11-15-credentials-screens.html`): one title line naming the
//! provider, the credential's name and its store, then the link to sign in,
//! clickable at a terminal with "Press c to copy the link" under it (#4850), a
//! device code alone on its line or a hidden paste prompt, then one result
//! line. `cw login`'s device sign-in uses the same link and copy key. Nothing
//! here prints a token or a pasted code.

use std::io::{IsTerminal as _, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::output::{Capabilities, Charset, OutputMode, Role, Status, Style, safe_hyperlink};

mod keys;

pub(super) use keys::KeyWatch;
#[cfg(unix)]
pub(super) use keys::readable as keys_readable;

/// The indent of every line under the screen's title.
pub(super) const INDENT: &str = "  ";

/// The hidden prompt for the code Claude shows after sign-in.
pub(super) const PASTE_CODE_PROMPT: &str = "  Paste the code Claude shows after you sign in > ";
pub(super) const ANTIGRAVITY_PASTE_CODE_PROMPT: &str =
    "  Paste the code Google shows after you sign in > ";

/// The hint under the link while `c` copies it.
pub(super) const COPY_HINT: &str = "Press c to copy the link";

/// Rows between the paste prompt and the `COPY_HINT` line above it
/// (`COPY_HINT\n\n<prompt>`), plus the synthetic-build note when compiled in.
pub(super) const PASTE_PROMPT_HINT_ROWS_ABOVE: u8 = if SYNTHETIC_SIGN_IN { 3 } else { 2 };

/// Rows between the waiting line and the `COPY_HINT` line in a device-code
/// flow (`COPY_HINT\n\nEnter this code:\n<CODE>\n\n<waiting>`).
pub(super) const DEVICE_CODE_HINT_ROWS_ABOVE: u8 = if SYNTHETIC_SIGN_IN { 6 } else { 5 };

/// Rows between the waiting line and the `COPY_HINT` line in `cw login`
/// (`COPY_HINT\n\n<waiting>`).
const LOGIN_HINT_ROWS_ABOVE: u8 = 2;

/// Where ChatGPT turns on the device-code sign-in Codex needs.
const CODEX_DEVICE_SETTINGS: &str = "https://chatgpt.com/#settings/Security";

/// What the sign-in screen may draw on stderr.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ScreenCaps {
    /// The link as an OSC 8 hyperlink: stderr is a capable terminal (TTY,
    /// `TERM` is not `dumb`, `NO_COLOR` is unset or empty, and not JSON).
    pub(super) link: bool,
    /// Style links and hints with colour/underline (`NO_COLOR` disables this).
    pub(super) color: bool,
    /// The copy key, its hint and the waiting line: an interactive
    /// terminal, and no JSON.
    pub(super) keys: bool,
}

#[cfg(test)]
impl ScreenCaps {
    /// Piped, or under `--output json`: the plain URL, no hint, no keys.
    pub(super) const PLAIN: Self = Self {
        link: false,
        color: false,
        keys: false,
    };
}

pub(super) fn screen_caps() -> ScreenCaps {
    let json = crate::error_report::json_requested(std::env::args_os().skip(1));
    let mode = if json {
        OutputMode::Machine
    } else {
        OutputMode::Text
    };
    screen_caps_from(Capabilities::from_process(mode))
}

fn screen_caps_from(caps: Capabilities) -> ScreenCaps {
    ScreenCaps {
        link: caps.hyperlinks_stderr,
        color: caps.color_stderr,
        keys: caps.live && caps.interactive,
    }
}

/// What a sign-in screen is for: the provider, the name the credential is
/// saved under, and where it is saved.
#[derive(Clone, Copy)]
pub(super) struct SignInScreen<'a> {
    provider: &'a str,
    name: &'a str,
    in_account: bool,
}

impl<'a> SignInScreen<'a> {
    /// A sign-in saved to this computer's local credential store.
    pub(super) const fn local(provider: &'a str, name: &'a str) -> Self {
        Self {
            provider,
            name,
            in_account: false,
        }
    }

    /// A sign-in saved to the user's Codewire account.
    pub(super) const fn cloud(provider: &'a str, name: &'a str) -> Self {
        Self {
            provider,
            name,
            in_account: true,
        }
    }

    /// The title line: what is connected, under which name, and where.
    pub(super) fn heading(self) -> String {
        let place = if self.in_account {
            "in your Codewire account"
        } else {
            "on this computer"
        };
        format!("Connect {} as {}, {place}\n\n", self.provider, self.name)
    }
}

/// The link screen: the title, then where to sign in, true whether or not a
/// browser opened. At a terminal the link is clickable and `c` copies it.
pub(super) fn link_screen(sign_in: SignInScreen<'_>, url: &str, caps: ScreenCaps) -> String {
    let style = Style::new(caps.color, Charset::Unicode).with_hyperlinks(caps.link);
    let link = style.hyperlink(url);
    let hint = if caps.keys {
        format!("{INDENT}{}\n", style.paint(Role::Dim, COPY_HINT))
    } else {
        String::new()
    };
    // Codex's device code works only once the account allows it (screen 3).
    let first_time = if sign_in.provider == "Codex" {
        let settings = style.hyperlink(CODEX_DEVICE_SETTINGS);
        format!(
            "{INDENT}First time? Turn on \"Enable device code authorization for Codex\" here:\n{INDENT}{settings}\n\n"
        )
    } else {
        String::new()
    };
    format!(
        "{}{first_time}{INDENT}Open this link to sign in:\n{INDENT}{link}\n{hint}",
        sign_in.heading()
    )
}

/// `url` as an OSC 8 hyperlink whose text is the URL itself, styled as a link
/// (cyan + underline) when `style` has colour; anything but a [`safe_link`]
/// stays plain text.
#[cfg(test)]
pub(super) fn styled_hyperlink(url: &str, style: Style) -> String {
    style.with_hyperlinks(true).hyperlink(url)
}

/// `url` as an uncoloured OSC 8 hyperlink whose text is the URL itself;
/// anything but a [`safe_link`] stays plain text.
#[cfg(test)]
pub(super) fn hyperlink(url: &str) -> String {
    styled_hyperlink(url, Style::new(false, Charset::Unicode))
}

/// A link a terminal may be handed: `https://`, or `http://` to the loopback
/// address a local Kind cluster serves on (#5422), with no control character
/// or space that could end the escape sequence or hide part of the link.
pub(super) fn safe_link(url: &str) -> bool {
    safe_hyperlink(url)
}

/// The device-code lines under the link screen of a device flow (Codex,
/// GitHub): the code alone on its line, so a double-click takes exactly the
/// code, and bold where `style` has colour.
pub(super) fn device_code_lines(code: &str, style: Style) -> String {
    format!(
        "\n{INDENT}Enter this code:\n{INDENT}{}\n",
        style.paint(Role::Strong, code)
    )
}

/// The one result line once a credential is saved: who signed in (or, for a
/// token, its name), and a token's expiry date.
pub(super) fn connected_result(
    sign_in: SignInScreen<'_>,
    who: &str,
    expires_at_unix: Option<u64>,
) -> String {
    const EXPIRES_FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[day padding:none] [month repr:short] [year]");
    let expires = expires_at_unix
        .and_then(|at| i64::try_from(at).ok())
        .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
        .and_then(|at| at.format(EXPIRES_FMT).ok())
        .map(|at| format!(" · expires {at}"))
        .unwrap_or_default();
    format!("{} connected as {who}{expires}", sign_in.provider)
}

/// The account a result line names: the credential's account hint (an email
/// or login), or its name when the provider gave none.
pub(super) fn signed_in_account<'a>(account_hint: Option<&'a str>, name: &'a str) -> &'a str {
    account_hint
        .map(str::trim)
        .filter(|hint| !hint.is_empty())
        .unwrap_or(name)
}

/// The OSC 52 sequence that asks the terminal to put `text` on the clipboard.
pub(super) fn osc52_copy(text: &str) -> String {
    format!("\x1b]52;c;{}\x07", BASE64.encode(text))
}

/// Copy `url` for the person who pressed `c`: OSC 52 to the terminal on
/// stderr, which reaches their own clipboard over SSH too, and the platform
/// clipboard when this is their own desktop. Returns the line that says so.
pub(super) fn copy_link(url: &str) -> String {
    let mut stderr = std::io::stderr();
    // Best effort: a terminal that drops OSC 52 still has the platform copy.
    let _ = stderr.write_all(osc52_copy(url).as_bytes());
    let _ = stderr.flush();
    platform_copy(url);
    let style = Capabilities::from_process(OutputMode::Text).stderr_style();
    format!("{INDENT}{} Copied", style.status(Status::Done))
}

/// The desktop's clipboard tool, if this session is on the desktop: over SSH
/// that clipboard is the remote machine's, so OSC 52 alone serves.
fn platform_copy(url: &str) {
    use std::process::Stdio;
    let var = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    if var("SSH_CONNECTION").is_some() || var("SSH_TTY").is_some() {
        return;
    }
    let tool: &[&str] = if cfg!(target_os = "macos") {
        &["pbcopy"]
    } else if var("WAYLAND_DISPLAY").is_some() {
        &["wl-copy"]
    } else if var("DISPLAY").is_some() {
        &["xclip", "-selection", "clipboard"]
    } else {
        return;
    };
    let Ok(mut child) = crate::process::command(tool[0], &[])
        .args(&tool[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        // A tool that can't take the link copies nothing; OSC 52 already did.
        let _ = stdin.write_all(url.as_bytes());
    }
    // wl-copy and xclip serve the selection from a child of their own and
    // return at once; pbcopy returns when done.
    // Bounded: a tool that hangs is stopped, and the copy is OSC 52's alone.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // A hung tool is stopped and reaped as far as it lets us; the copy stands.
    let _ = child.kill();
    let _ = child.wait();
}

/// The link screen, then the browser at a terminal. The link is on its own
/// line first, so it works when no browser opens; the browser is started
/// fully detached, so nothing it prints reaches a prompt.
pub(super) fn open_sign_in_link(sign_in: SignInScreen<'_>, url: &str) {
    show_link(sign_in, url);
    if SYNTHETIC_SIGN_IN {
        eprintln!("{SYNTHETIC_SIGN_IN_NOTE}");
    }
    if opens_browser_here() {
        // The link above is the way there when no browser starts.
        let _ = super::platform_commands::open_browser(url);
    }
}

/// A build with the non-shipping `local-broker-synthetic-smoke` feature
/// answers its sign-ins in process, so it never opens a provider's page:
/// loading it alone would reach the provider with the person's own cookies
/// (#5592).
const SYNTHETIC_SIGN_IN: bool = cfg!(feature = "local-broker-synthetic-smoke");
const SYNTHETIC_SIGN_IN_NOTE: &str =
    "This test build answers the sign-in itself; don't open the link.";

/// Whether this process starts the browser for a sign-in: at a terminal,
/// and not in a synthetic build.
pub(super) fn opens_browser_here() -> bool {
    opens_browser(
        SYNTHETIC_SIGN_IN,
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
    )
}

/// Whether a sign-in starts the browser: only at a terminal, and never in a
/// synthetic build.
fn opens_browser(synthetic: bool, at_terminal: bool) -> bool {
    at_terminal && !synthetic
}

/// The Claude sign-in page, in both placements: the authorize link, then
/// the code Claude shows, read as `code#state` from a no-echo prompt or
/// stdin, never argv ([`super::credential_input::prompt_claude_code`]).
pub(super) fn claude_sign_in_code(
    sign_in: SignInScreen<'_>,
    authorize_url: &str,
) -> anyhow::Result<codewire_protected_store::ProtectedValue> {
    open_sign_in_link(sign_in, authorize_url);
    eprintln!();
    let copy = screen_caps().keys.then_some(authorize_url);
    super::credential_input::prompt_claude_code(copy)
}

/// The Antigravity sign-in page, in both placements: Google's authorize link,
/// then the raw authorization code, callback URL, or `code#state` read from a
/// no-echo prompt or stdin, never argv ([`super::credential_input::prompt_antigravity_code`]).
pub(super) fn antigravity_sign_in_code(
    sign_in: SignInScreen<'_>,
    authorize_url: &str,
) -> anyhow::Result<codewire_protected_store::ProtectedValue> {
    open_sign_in_link(sign_in, authorize_url);
    eprintln!();
    let copy = screen_caps().keys.then_some(authorize_url);
    super::credential_input::prompt_antigravity_code(copy)
}

/// The device sign-in link `cw login` and `cw setup` show and open:
/// `verification_uri_complete` when it shares `verification_uri`'s origin and
/// carries `user_code=`, otherwise `verification_uri` with `user_code=`
/// attached so the browser pre-fills the code (#5105).
pub(super) fn device_sign_in_url(
    verification_uri: &str,
    verification_uri_complete: &str,
    user_code: &str,
) -> String {
    let Ok(base) = url::Url::parse(verification_uri) else {
        return verification_uri.to_owned();
    };
    if safe_link(verification_uri_complete)
        && let Ok(complete) = url::Url::parse(verification_uri_complete)
        && complete.origin() == base.origin()
        && complete
            .query_pairs()
            .any(|(key, value)| key == "user_code" && !value.is_empty())
    {
        return verification_uri_complete.to_owned();
    }
    if user_code.is_empty()
        || base
            .query_pairs()
            .any(|(key, value)| key == "user_code" && !value.is_empty())
    {
        return verification_uri.to_owned();
    }
    let mut with_code = base;
    with_code
        .query_pairs_mut()
        .append_pair("user_code", user_code);
    with_code.into()
}

/// `cw login`'s device sign-in: the page, the code and the wait for `polled`.
/// Scripts read the three stdout lines from a pipe, so they stay as they
/// are; at a terminal the link is clickable and `c` copies it while the
/// login waits (#4850).
///
/// The caller owns `keys` so its signal listener and sticky Ctrl-C flag stay
/// live after raw mode ends, until the issued tokens are saved or revoked.
pub(super) async fn device_login_wait<T>(
    url: &str,
    code: &str,
    keys: &KeyWatch,
    polled: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    // The server names the page; nothing else reaches the terminal or the
    // browser.
    anyhow::ensure!(
        safe_link(url),
        "the server sent a sign-in page that isn't a plain https link; nothing was opened"
    );
    let mode = if crate::error_report::json_requested(std::env::args_os().skip(1)) {
        OutputMode::Machine
    } else {
        OutputMode::Text
    };
    let caps = Capabilities::from_process(mode);
    let screen = screen_caps_from(caps);
    let opens = opens_browser_here();
    print!(
        "{}",
        device_page_lines_styled(url, code, opens, caps.stdout_style())
    );
    if opens {
        // The link printed above is the way there when no browser starts.
        let _ = super::platform_commands::open_browser(url);
    }
    if screen.keys {
        // The key watch draws the waiting line under the hint.
        eprintln!(
            "{INDENT}{}",
            caps.stderr_style().paint(Role::Dim, COPY_HINT)
        );
    } else {
        eprintln!("Waiting for authorization...");
    }
    keys.watch(url, LOGIN_HINT_ROWS_ABOVE);
    let polled = polled.await;
    keys.stop_keys();
    polled
}

/// The device sign-in's stdout lines with `url` rendered through `style`
/// (OSC 8 hyperlink on a capable stdout TTY; plain unwrapped URL when piped,
/// redirected, `NO_COLOR=1`, `TERM=dumb`, or JSON).
fn device_page_lines_styled(url: &str, code: &str, opens_browser: bool, style: Style) -> String {
    let link = style.hyperlink(url);
    device_page_lines(&link, code, opens_browser)
}

/// The device sign-in's stdout lines. "Opening browser" only when it opens
/// one; the link and code lines keep their words, which scripts read.
fn device_page_lines(link: &str, code: &str, opens_browser: bool) -> String {
    let opening = if opens_browser {
        "Opening browser to authorize...\n"
    } else {
        ""
    };
    format!("{opening}If browser doesn't open, visit: {link}\nYour code: {code}\n")
}

/// Show the link screen on stderr. The link is copied only when `c` is
/// pressed ([`copy_link`]), not when the screen appears.
pub(super) fn show_link(sign_in: SignInScreen<'_>, url: &str) {
    eprint!("{}", link_screen(sign_in, url, screen_caps()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MapEnv;
    use crate::output::{TerminalFacts, hyperlink_id};

    const URL: &str = "https://claude.com/cai/oauth/authorize?code=true&state=s";
    const PLAIN: Style = Style::new(false, Charset::Unicode);
    const COLOURED: Style = Style::new(true, Charset::Unicode);

    /// A sign-in opens the browser only at a terminal, and a synthetic build
    /// never opens it, so its connect never loads a provider's real page
    /// (#5592).
    #[test]
    fn a_synthetic_build_never_opens_the_browser() {
        assert!(opens_browser(false, true));
        assert!(!opens_browser(false, false));
        assert!(!opens_browser(true, true));
        assert!(!opens_browser(true, false));
        assert_eq!(
            SYNTHETIC_SIGN_IN,
            cfg!(feature = "local-broker-synthetic-smoke")
        );
    }

    /// The device sign-in link always carries `?user_code=` so clicking or
    /// opening it pre-fills the browser's code boxes (#5105).
    #[test]
    fn device_sign_in_url_carries_user_code_on_the_verification_origin() {
        assert_eq!(
            device_sign_in_url(
                "https://codewire.sh/device",
                "https://codewire.sh/device?user_code=MFGP-TJKL",
                "MFGP-TJKL",
            ),
            "https://codewire.sh/device?user_code=MFGP-TJKL"
        );
        assert_eq!(
            device_sign_in_url(
                "http://127.0.0.1:8080/device",
                "http://127.0.0.1:8080/device?user_code=BCDF-GHJK",
                "BCDF-GHJK",
            ),
            "http://127.0.0.1:8080/device?user_code=BCDF-GHJK"
        );
        assert_eq!(
            device_sign_in_url("https://codewire.sh/device", "", "MFGP-TJKL"),
            "https://codewire.sh/device?user_code=MFGP-TJKL"
        );
        assert_eq!(
            device_sign_in_url(
                "https://codewire.sh/device?from=cli",
                "https://codewire.sh/device?from=cli",
                "MFGP-TJKL",
            ),
            "https://codewire.sh/device?from=cli&user_code=MFGP-TJKL"
        );
        assert_eq!(
            device_sign_in_url(
                "https://codewire.sh/device?user_code=MFGP-TJKL",
                "",
                "MFGP-TJKL",
            ),
            "https://codewire.sh/device?user_code=MFGP-TJKL"
        );
        // A cross-origin complete URI is ignored in favour of verification_uri.
        assert_eq!(
            device_sign_in_url(
                "https://codewire.sh/device",
                "https://evil.test/device?user_code=MFGP-TJKL",
                "MFGP-TJKL",
            ),
            "https://codewire.sh/device?user_code=MFGP-TJKL"
        );
        // Unsafe links still remain unsafe so `device_login_wait` rejects them.
        assert!(!safe_link(&device_sign_in_url(
            "http://example.com/device",
            "http://example.com/device?user_code=MFGP-TJKL",
            "MFGP-TJKL",
        )));
    }

    /// The device sign-in says it opens a browser only when it does: never
    /// without a terminal, where `cw setup` and `cw login` run in scripts.
    #[test]
    fn the_device_page_says_it_opens_a_browser_only_when_it_does() {
        let url = "https://codewire.test/device?user_code=ABCD-1234";
        assert_eq!(
            device_page_lines(url, "ABCD-1234", false),
            format!("If browser doesn't open, visit: {url}\nYour code: ABCD-1234\n")
        );
        assert_eq!(
            device_page_lines(url, "ABCD-1234", true),
            format!(
                "Opening browser to authorize...\nIf browser doesn't open, visit: {url}\nYour code: ABCD-1234\n"
            )
        );
    }

    #[test]
    fn the_title_names_the_provider_the_name_and_the_store() {
        assert_eq!(
            link_screen(
                SignInScreen::local("Claude (sign-in)", "n@example.com"),
                URL,
                ScreenCaps::PLAIN
            ),
            format!(
                "Connect Claude (sign-in) as n@example.com, on this computer\n\n  Open this link to sign in:\n  {URL}\n"
            )
        );
        assert!(
            SignInScreen::cloud("Claude (token)", "ci")
                .heading()
                .starts_with("Connect Claude (token) as ci, in your Codewire account\n")
        );
        // The link is alone on its line, so it can be selected whole.
        assert!(
            link_screen(SignInScreen::local("Codex", "work"), URL, ScreenCaps::PLAIN)
                .lines()
                .any(|line| line.trim() == URL)
        );
    }

    /// At a terminal the link is an OSC 8 hyperlink with the copy hint under
    /// it; piped, it is the plain URL with no hint and no escape sequence.
    #[test]
    fn the_link_is_clickable_with_the_copy_hint_only_at_a_terminal() {
        let screen = SignInScreen::local("Codex", "n@example.com");
        let terminal = ScreenCaps {
            link: true,
            color: false,
            keys: true,
        };
        assert_eq!(
            link_screen(screen, URL, terminal),
            format!(
                "Connect Codex as n@example.com, on this computer\n\n  First time? Turn on \"Enable device code authorization for Codex\" here:\n  {}\n\n  Open this link to sign in:\n  {}\n  Press c to copy the link\n",
                hyperlink(CODEX_DEVICE_SETTINGS),
                hyperlink(URL)
            )
        );
        let coloured_terminal = ScreenCaps {
            link: true,
            color: true,
            keys: true,
        };
        assert_eq!(
            link_screen(screen, URL, coloured_terminal),
            format!(
                "Connect Codex as n@example.com, on this computer\n\n  First time? Turn on \"Enable device code authorization for Codex\" here:\n  {}\n\n  Open this link to sign in:\n  {}\n  \x1b[2mPress c to copy the link\x1b[0m\n",
                styled_hyperlink(CODEX_DEVICE_SETTINGS, COLOURED),
                styled_hyperlink(URL, COLOURED)
            )
        );
        let piped = link_screen(screen, URL, ScreenCaps::PLAIN);
        assert!(!piped.contains('\x1b'), "{piped:?}");
        assert!(!piped.contains(COPY_HINT));
    }

    #[test]
    fn the_hyperlink_is_osc_8_around_the_url() {
        let url = "https://example.test/a";
        let id = hyperlink_id(url);
        assert_eq!(
            hyperlink(url),
            format!("\x1b]8;id={id};{url}\x1b\\{url}\x1b]8;;\x1b\\")
        );
        assert_eq!(
            styled_hyperlink(url, COLOURED),
            format!("\x1b]8;id={id};{url}\x1b\\\x1b[36;4m{url}\x1b[0m\x1b]8;;\x1b\\")
        );
    }

    /// A long (~676-char) Antigravity Google OAuth URL gets a deterministic
    /// OSC 8 `id=` parameter (grouping wrapped rows into one clickable target)
    /// and cyan underline styling at a capable TTY, preserves a plain
    /// unwrapped URL with zero escapes under `NO_COLOR=1` (keeping the plain
    /// copy hint) and `TERM=dumb`, and emits zero escapes when piped (#6555,
    /// #6926).
    #[test]
    fn long_antigravity_oauth_url_is_styled_and_grouped_with_osc8_id() {
        let long_url = concat!(
            "https://accounts.google.com/o/oauth2/auth",
            "?client_id=1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com",
            "&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback",
            "&response_type=code",
            "&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform",
            "+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fuserinfo.email",
            "+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fuserinfo.profile",
            "+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcclog",
            "+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fexperimentsandconfigs",
            "+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Faicode",
            "+openid",
            "&access_type=offline",
            "&prompt=consent",
            "&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "&code_challenge_method=S256",
            "&state=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert!(long_url.len() > 600, "expected ~676-char Google OAuth URL");
        assert!(safe_link(long_url));
        let id = hyperlink_id(long_url);
        assert!(id.starts_with("cw-") && id.len() == 19, "{id}");

        let all_tty = TerminalFacts {
            stdin_tty: true,
            stdout_tty: true,
            stderr_tty: true,
            columns: Some(80),
            rows: Some(24),
        };
        let screen = SignInScreen::cloud("Antigravity", "agy");
        for vars in [
            &[("TERM", "xterm-ghostty")][..],
            &[
                ("TERM", "tmux-256color"),
                ("TMUX", "/tmp/tmux-1000/default,1,0"),
            ],
        ] {
            let caps = screen_caps_from(Capabilities::detect(
                OutputMode::Text,
                &all_tty,
                &MapEnv::new(vars.iter().copied()),
            ));
            let coloured = link_screen(screen, long_url, caps);
            assert!(
                coloured.contains(&format!(
                    "\x1b]8;id={id};{long_url}\x1b\\\x1b[36;4m{long_url}\x1b[0m\x1b]8;;\x1b\\"
                )),
                "{vars:?}: {coloured:?}"
            );
            assert!(
                coloured.ends_with("  \x1b[2mPress c to copy the link\x1b[0m\n"),
                "{vars:?}: {coloured:?}"
            );
        }

        let no_color_caps = screen_caps_from(Capabilities::detect(
            OutputMode::Text,
            &all_tty,
            &MapEnv::new([("TERM", "xterm-ghostty"), ("NO_COLOR", "1")]),
        ));
        let no_color = link_screen(screen, long_url, no_color_caps);
        assert!(!no_color.contains('\x1b'), "{no_color:?}");
        assert!(no_color.lines().any(|line| line.trim() == long_url));
        assert!(
            no_color.ends_with("  Press c to copy the link\n"),
            "{no_color:?}"
        );

        let dumb_caps = screen_caps_from(Capabilities::detect(
            OutputMode::Text,
            &all_tty,
            &MapEnv::new([("TERM", "dumb")]),
        ));
        let dumb = link_screen(screen, long_url, dumb_caps);
        assert!(!dumb.contains('\x1b'), "{dumb:?}");
        assert!(dumb.lines().any(|line| line.trim() == long_url));
        assert!(!dumb.contains(COPY_HINT));

        let piped_caps = screen_caps_from(Capabilities::detect(
            OutputMode::Text,
            &TerminalFacts::default(),
            &MapEnv::new([("TERM", "xterm-ghostty")]),
        ));
        let piped = link_screen(screen, long_url, piped_caps);
        assert!(!piped.contains('\x1b'), "{piped:?}");
        assert!(piped.lines().any(|line| line.trim() == long_url));
        assert!(!piped.contains(COPY_HINT));
    }

    /// `cw login`'s stdout sign-in URL follows stdout's own capabilities:
    /// OSC 8 on a capable stdout TTY (Ghostty or tmux, even if stderr is
    /// redirected), and plain unwrapped text when piped, under `NO_COLOR=1`,
    /// `TERM=dumb`, or `--output json` (#6926).
    #[test]
    fn device_login_url_follows_stdout_capabilities() {
        let url = "https://codewire.sh/device?user_code=ABCD-1234";
        let id = hyperlink_id(url);
        let expected_link =
            format!("\x1b]8;id={id};{url}\x1b\\\x1b[36;4m{url}\x1b[0m\x1b]8;;\x1b\\");

        let stdout_only_tty = TerminalFacts {
            stdin_tty: false,
            stdout_tty: true,
            stderr_tty: false,
            columns: Some(80),
            rows: Some(24),
        };
        for vars in [
            &[("TERM", "xterm-ghostty")][..],
            &[
                ("TERM", "tmux-256color"),
                ("TMUX", "/tmp/tmux-1000/default,1,0"),
            ],
        ] {
            let caps = Capabilities::detect(
                OutputMode::Text,
                &stdout_only_tty,
                &MapEnv::new(vars.iter().copied()),
            );
            let rendered = device_page_lines_styled(url, "ABCD-1234", false, caps.stdout_style());
            assert_eq!(
                rendered,
                format!("If browser doesn't open, visit: {expected_link}\nYour code: ABCD-1234\n"),
                "{vars:?}"
            );
        }

        let all_tty = TerminalFacts {
            stdin_tty: true,
            stdout_tty: true,
            stderr_tty: true,
            columns: Some(80),
            rows: Some(24),
        };
        let plain_expected =
            format!("If browser doesn't open, visit: {url}\nYour code: ABCD-1234\n");
        for (case, mode, facts, vars) in [
            (
                "piped stdout",
                OutputMode::Text,
                TerminalFacts {
                    stdout_tty: false,
                    ..all_tty
                },
                &[("TERM", "xterm-ghostty")][..],
            ),
            (
                "NO_COLOR=1",
                OutputMode::Text,
                all_tty,
                &[("TERM", "xterm-ghostty"), ("NO_COLOR", "1")],
            ),
            ("TERM=dumb", OutputMode::Text, all_tty, &[("TERM", "dumb")]),
            (
                "JSON mode",
                OutputMode::Machine,
                all_tty,
                &[("TERM", "xterm-ghostty")],
            ),
        ] {
            let caps = Capabilities::detect(mode, &facts, &MapEnv::new(vars.iter().copied()));
            let rendered = device_page_lines_styled(url, "ABCD-1234", false, caps.stdout_style());
            assert_eq!(rendered, plain_expected, "{case}");
            assert!(!rendered.contains('\x1b'), "{case}: {rendered:?}");
        }
    }

    /// A link from a server is handed to the terminal only when it is a
    /// plain https link, or plain http to the loopback address (#5422).
    #[test]
    fn only_a_plain_https_or_loopback_http_link_becomes_a_hyperlink() {
        for unsafe_link in [
            "http://example.test/a",
            "http://127.0.0.1.example.com/device",
            "http://127.0.0.1@example.com/device",
            "http://user@127.0.0.1/device",
            "http://user:pass@127.0.0.1/device",
            "http://example.com/#127.0.0.1",
            "http://example.com/?next=http://127.0.0.1/",
            "http://192.168.1.10/device",
            "http://10.0.0.1:8080/device",
            "http://127.0.0.2/device",
            "http://2130706433/device",
            "http://0x7f.0.0.1/device",
            "http://0177.0.0.1/device",
            "http://127.1/device",
            "http://[0:0:0:0:0:0:0:1]/device",
            "http://[::ffff:127.0.0.1]/device",
            "http://127.0.0.1:080/device",
            "http://localhost/device",
            "http://localhost:8080/device",
            "HTTP://127.0.0.1/device",
            "http://127.0.0.1/device b",
            "http://127.0.0.1/\x1b]8;;https://evil.test\x1b\\",
            "javascript:alert(1)",
            "https://example.test/a\x1b]8;;https://evil.test\x1b\\",
            "https://example.test/a b",
            "https://example.test/\x07",
        ] {
            assert!(!safe_link(unsafe_link), "{unsafe_link:?}");
            assert_eq!(hyperlink(unsafe_link), unsafe_link);
        }
        for link in [
            "https://codewire-dev.sh/device?user_code=ABCD-1234",
            "http://127.0.0.1/device?user_code=ABCD-1234",
            "http://127.0.0.1:8080/device?user_code=ABCD-1234",
            "http://127.0.0.1",
            "http://[::1]/device",
            "http://[::1]:8080/device#code",
            "http://127.0.0.1:80/device",
        ] {
            assert!(safe_link(link), "{link:?}");
            assert!(hyperlink(link).starts_with("\x1b]8;id=cw-"), "{link:?}");
        }
    }

    /// Loopback is the only plain-http exception: the same link on any other
    /// host is still refused.
    #[test]
    fn plain_http_is_refused_everywhere_but_loopback() {
        assert!(safe_link("http://127.0.0.1:8080/device"));
        assert!(!safe_link("http://example.com/device"));
        assert!(!safe_link("http://example.com:8080/device"));
    }

    #[test]
    fn the_device_code_is_alone_on_its_line_and_bold_only_with_colour() {
        let plain = device_code_lines("K7QF-2M9XD", PLAIN);
        assert_eq!(plain, "\n  Enter this code:\n  K7QF-2M9XD\n");
        assert!(!plain.contains('\x1b'));
        let coloured = device_code_lines("K7QF-2M9XD", Style::new(true, Charset::Unicode));
        assert!(
            coloured
                .lines()
                .any(|line| line == "  \x1b[1mK7QF-2M9XD\x1b[0m")
        );
    }

    #[test]
    fn the_result_line_names_who_connected_and_a_tokens_expiry() {
        assert_eq!(
            connected_result(
                SignInScreen::local("Claude (sign-in)", "n@example.com"),
                "n@example.com",
                None,
            ),
            "Claude (sign-in) connected as n@example.com"
        );
        // 2027-11-15 00:00 UTC.
        assert_eq!(
            connected_result(
                SignInScreen::local("Claude (token)", "ci"),
                "ci",
                Some(1_826_236_800)
            ),
            "Claude (token) connected as ci · expires 15 Nov 2027"
        );
    }

    #[test]
    fn the_signed_in_account_is_the_hint_unless_the_provider_gave_none() {
        assert_eq!(
            signed_in_account(Some(" person@example.test "), "work"),
            "person@example.test"
        );
        assert_eq!(signed_in_account(Some("  "), "work"), "work");
        assert_eq!(signed_in_account(None, "work"), "work");
    }

    #[test]
    fn osc52_carries_the_link_base64_encoded() {
        let sequence = osc52_copy(URL);
        let encoded = sequence
            .strip_prefix("\x1b]52;c;")
            .and_then(|rest| rest.strip_suffix('\x07'))
            .unwrap();
        assert_eq!(BASE64.decode(encoded).unwrap(), URL.as_bytes());
    }

    #[test]
    fn the_paste_prompt_says_where_the_code_comes_from() {
        assert_eq!(
            PASTE_CODE_PROMPT,
            "  Paste the code Claude shows after you sign in > "
        );
        assert_eq!(
            ANTIGRAVITY_PASTE_CODE_PROMPT,
            "  Paste the code Google shows after you sign in > "
        );
    }
}
