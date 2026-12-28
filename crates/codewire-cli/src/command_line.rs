//! `cw run COMMAND [ARG]...`: where cw's own options end and the command
//! begins.
//!
//! cw's options go before the command and everything after it belongs to
//! the command, so `--` is optional. Before clap parses, [`separate_command`]
//! finds the first word that is neither an option nor an option's value and
//! puts `--` in front of it, so `cw run npm test` parses exactly as
//! `cw run -- npm test` always has. `claude` and `codex` there are still the
//! agent positional, so `cw run claude --in app` keeps its meaning.
//!
//! An option of cw's after a command it separated, as in
//! `cw run npm test --in app`, is refused with the line that means it,
//! because passing it to the program silently would surprise as much as
//! taking it from the program would. `cw run -- npm test --in app` gives it
//! to the program.

use std::ffi::OsString;
use std::sync::{Mutex, PoisonError};

use crate::OutputFormat;
use clap::CommandFactory as _;

/// Subcommands whose first plain word starts the command.
const RUNS: &[&str] = &["run", "exec"];
/// First words that are `cw run`'s agent positional, not a command.
const AGENTS: &[&str] = &["claude", "codex"];
/// cw's options that a program is unlikely to take: after a separated
/// command they are refused rather than passed on.
const MISPLACED: &[&str] = &[
    "--in", "--name", "--parent", "--detach", "--local", "--cloud",
];
/// `cw proxy run` options that a wrapped program is unlikely to take: after a
/// separated command they are refused rather than passed on.
const MISPLACED_PROXY: &[&str] = &[
    "--profile",
    "--no-profile",
    "--no-credentials",
    "--secrets",
    "--user-secrets",
    "--org-secrets",
    "--org",
    "--env-file",
    "--dry-run",
    "--trace",
    "--local",
    "--cloud",
];

/// The environment one word before `--` named, and the command after it, as
/// written, so a word that names no environment can give both readings.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NamedEnvironment {
    subcommand: String,
    name: String,
    command: Vec<String>,
}

static NAMED: Mutex<Option<NamedEnvironment>> = Mutex::new(None);

/// `error`, or, when it says that the environment a word before `--` named
/// doesn't exist, that word's two readings (#4701): `cw exec ls -- -la` used
/// to run `ls`.
pub(crate) fn name_hint(error: anyhow::Error) -> anyhow::Error {
    let named = NAMED.lock().unwrap_or_else(PoisonError::into_inner).clone();
    match named {
        Some(named) => hint_for(error, &named),
        None => error,
    }
}

/// `run`'s result, with [`name_hint`] applied to its failure.
pub(crate) async fn name_hint_after(
    run: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    run.await.map_err(name_hint)
}

fn hint_for(error: anyhow::Error, named: &NamedEnvironment) -> anyhow::Error {
    let text = format!("{error:#}");
    let not_found = ["not found", "environment is named", "matches"]
        .iter()
        .any(|said| text.contains(said));
    if !not_found || !text.contains(&format!("{:?}", named.name)) {
        return error;
    }
    let NamedEnvironment {
        subcommand,
        name,
        command,
    } = named;
    // The simplest line that runs it: `cw` puts the separator before the
    // command itself, so one is written only when a later word is one of
    // `cw`'s own options and would otherwise be read as cw's.
    let escape = command.iter().any(|word| misplaced(&OsString::from(word)));
    let mut written = format!("cw {subcommand} --in ENV");
    if escape {
        written.push_str(" --");
    }
    for word in std::iter::once(name).chain(command) {
        written.push(' ');
        written.push_str(word);
    }
    anyhow::anyhow!("no environment named {name}; to run {name}, write `{written}`")
}

/// `args` with `--` before a run's command, or the refusal of an option of
/// cw's written after the command. Anything else is returned unchanged for
/// clap to parse or refuse.
pub(crate) fn separate_command(args: Vec<OsString>) -> anyhow::Result<Vec<OsString>> {
    let root = crate::Cli::command();
    separate_command_with(args, &root)
}

pub(crate) fn separate_command_with(
    args: Vec<OsString>,
    root: &clap::Command,
) -> anyhow::Result<Vec<OsString>> {
    let Some((index, name)) = subcommand_at(&args, root) else {
        return Ok(args);
    };
    if name == "proxy" {
        return separate_proxy_run(args, index, root);
    }
    if !RUNS.contains(&name.as_str()) {
        return Ok(args);
    }
    let Some(subcommand) = root.find_subcommand(&name) else {
        return Ok(args);
    };
    let options = Options::of(root).and(subcommand);
    let Some(start) = first_word(&args, index + 1, &options) else {
        return Ok(args);
    };
    let first = args[start].to_string_lossy();
    if name == "run" && AGENTS.contains(&first.as_ref()) {
        return Ok(args);
    }
    // `cw exec NAME -- COMMAND`, as `cw ports NAME` and `cw stop NAME` take
    // their environment: one word before an explicit `--` names the
    // environment, unless `--in` already does (#4701).
    let named_in = args[index + 1..start]
        .iter()
        .any(|arg| arg == "--in" || arg.to_string_lossy().starts_with("--in="));
    if !named_in && args.get(start + 1).is_some_and(|arg| arg == "--") {
        *NAMED.lock().unwrap_or_else(PoisonError::into_inner) = Some(NamedEnvironment {
            subcommand: name.clone(),
            name: first.into_owned(),
            command: args[start + 2..]
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
        });
        let mut named = args;
        named.insert(start, OsString::from("--in"));
        return Ok(named);
    }
    if let Some(at) = (start..args.len())
        .take_while(|&at| args[at] != "--")
        .find(|&at| misplaced(&args[at]))
    {
        anyhow::bail!(misplaced_refusal(&args, start, at, &options));
    }
    let mut separated = args;
    separated.insert(start, OsString::from("--"));
    Ok(separated)
}

/// Separate `cw proxy run [OPTIONS] COMMAND [ARG]...` so `--` is optional,
/// refusing misplaced `cw proxy` options written after `COMMAND`.
fn separate_proxy_run(
    args: Vec<OsString>,
    proxy_index: usize,
    root: &clap::Command,
) -> anyhow::Result<Vec<OsString>> {
    let Some(proxy_cmd) = root.find_subcommand("proxy") else {
        return Ok(args);
    };
    let proxy_options = Options::of(root).and(proxy_cmd);
    let Some(sub_index) = first_word(&args, proxy_index + 1, &proxy_options) else {
        return Ok(args);
    };
    if args[sub_index].to_str() != Some("run") {
        return Ok(args);
    }
    let Some(run_cmd) = proxy_cmd.find_subcommand("run") else {
        return Ok(args);
    };
    let options = proxy_options.and(run_cmd);
    let Some(start) = first_word(&args, sub_index + 1, &options) else {
        return Ok(args);
    };
    if let Some(at) = (start..args.len())
        .take_while(|&at| args[at] != "--")
        .find(|&at| misplaced_in(&args[at], MISPLACED_PROXY))
    {
        anyhow::bail!(misplaced_refusal(&args, start, at, &options));
    }
    let mut separated = args;
    separated.insert(start, OsString::from("--"));
    Ok(separated)
}

/// The index and name of the subcommand, after any root options.
fn subcommand_at(args: &[OsString], root: &clap::Command) -> Option<(usize, String)> {
    let options = Options::of(root);
    let at = first_word(args, 1, &options)?;
    Some((at, args[at].to_str()?.to_owned()))
}

/// The first word from `from` on that is not an option or an option's
/// value; `None` at `--`, at the end, or at an option clap does not know.
fn first_word(args: &[OsString], from: usize, options: &Options) -> Option<usize> {
    let mut at = from;
    while at < args.len() {
        let word = args[at].to_str()?;
        if word == "--" {
            return None;
        }
        if let Some(long) = word.strip_prefix("--") {
            if long.contains('=') {
                at += 1;
                continue;
            }
            let takes_value = options.long(long)?;
            at += if takes_value { 2 } else { 1 };
            continue;
        }
        if let Some(shorts) = word.strip_prefix('-').filter(|shorts| !shorts.is_empty()) {
            let mut value_follows = false;
            for (offset, short) in shorts.char_indices() {
                if options.short(short)? {
                    // The rest of the word is the value, or the next word is.
                    value_follows = offset + short.len_utf8() == shorts.len();
                    break;
                }
            }
            at += if value_follows { 2 } else { 1 };
            continue;
        }
        return Some(at);
    }
    None
}

fn misplaced(word: &OsString) -> bool {
    misplaced_in(word, MISPLACED)
}

fn misplaced_in(word: &OsString, list: &[&str]) -> bool {
    let word = word.to_string_lossy();
    let name = word.split('=').next().unwrap_or_default();
    list.contains(&name)
}

/// The refusal naming the line that means it: the misplaced option, with
/// its value, moved in front of the command, or left out when the same
/// option is already there.
fn misplaced_refusal(args: &[OsString], start: usize, at: usize, options: &Options) -> String {
    let option = args[at].to_string_lossy().into_owned();
    let name = option.split('=').next().unwrap_or_default().to_owned();
    let takes_value = !option.contains('=')
        && options.long(name.trim_start_matches('-')).unwrap_or(false)
        && at + 1 < args.len();
    let moved_end = if takes_value { at + 2 } else { at + 1 };
    let word = |arg: &OsString| crate::commands::shell_word(&arg.to_string_lossy());
    let mut line: Vec<String> = std::iter::once("cw".to_owned())
        .chain(args[1..start].iter().map(word))
        .collect();
    let given = args[1..start]
        .iter()
        .any(|arg| arg.to_string_lossy().split('=').next() == Some(name.as_str()));
    if !given {
        line.extend(args[at..moved_end].iter().map(word));
    }
    line.extend(args[start..at].iter().map(word));
    line.extend(args[moved_end..].iter().map(word));
    let mut literal: Vec<String> = std::iter::once("cw".to_owned())
        .chain(args[1..start].iter().map(word))
        .collect();
    literal.push("--".to_owned());
    literal.extend(args[start..].iter().map(word));
    format!(
        "`{name}` goes before the command: `{}`. To give `{name}` to the program instead, put `--` before the command: `{}`",
        line.join(" "),
        literal.join(" ")
    )
}

/// The options clap knows at one level: whether each takes a value.
struct Options {
    longs: Vec<(String, bool)>,
    shorts: Vec<(char, bool)>,
}

impl Options {
    fn of(command: &clap::Command) -> Self {
        Self {
            longs: Vec::new(),
            shorts: Vec::new(),
        }
        .and(command)
    }

    fn and(mut self, command: &clap::Command) -> Self {
        for arg in command.get_arguments() {
            if arg.is_positional() {
                continue;
            }
            let takes_value = arg.get_action().takes_values();
            for long in arg.get_long_and_visible_aliases().into_iter().flatten() {
                self.longs.push((long.to_owned(), takes_value));
            }
            for short in arg.get_short_and_visible_aliases().into_iter().flatten() {
                self.shorts.push((short, takes_value));
            }
        }
        // clap adds these when it builds the command.
        self.longs.push(("help".to_owned(), false));
        self.shorts.push(('h', false));
        if command.get_version().is_some() {
            self.longs.push(("version".to_owned(), false));
            self.shorts.push(('V', false));
        }
        self
    }

    fn long(&self, name: &str) -> Option<bool> {
        self.longs
            .iter()
            .find(|(long, _)| long == name)
            .map(|(_, takes)| *takes)
    }

    fn short(&self, name: char) -> Option<bool> {
        self.shorts
            .iter()
            .find(|(short, _)| *short == name)
            .map(|(_, takes)| *takes)
    }
}

/// Whether the invoked command, at any depth, asked for `--output json` or `--json`.
pub(super) fn requested_json_output(matches: &clap::ArgMatches) -> bool {
    std::iter::successors(Some(matches), |matches| {
        matches.subcommand().map(|(_, matches)| matches)
    })
    .any(|matches| {
        matches!(
            matches.try_get_one::<OutputFormat>("output"),
            Ok(Some(OutputFormat::Json))
        ) || matches!(matches.try_get_one::<bool>("json"), Ok(Some(true)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn separated(line: &str) -> Result<String, String> {
        let args: Vec<OsString> = line.split(' ').map(OsString::from).collect();
        separate_command(args)
            .map(|args| {
                args.iter()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .map_err(|error| error.to_string())
    }

    #[test]
    fn a_command_after_run_is_separated_from_cw_options() {
        for (line, expected) in [
            ("cw run npm test", "cw run -- npm test"),
            ("cw run --in app npm test", "cw run --in app -- npm test"),
            (
                "cw --local run -d -e K=V -w /src --name dev npm run dev",
                "cw --local run -d -e K=V -w /src --name dev -- npm run dev",
            ),
            ("cw run -eK=V -t make", "cw run -eK=V -t -- make"),
            ("cw run --in=app make -j8", "cw run --in=app -- make -j8"),
            (
                "cw -s https://cw.example run ls -la",
                "cw -s https://cw.example run -- ls -la",
            ),
            // A program's own options after the command are its own.
            ("cw run grep -e x -d", "cw run -- grep -e x -d"),
        ] {
            assert_eq!(separated(line).as_deref(), Ok(expected), "{line}");
        }
    }

    /// `cw exec NAME -- COMMAND` and `cw run NAME -- COMMAND` name the
    /// environment as `--in NAME` does (#4701).
    #[test]
    fn one_word_before_an_explicit_separator_names_the_environment() {
        for (line, expected) in [
            (
                "cw exec walk -- cat /etc/hostname",
                "cw exec --in walk -- cat /etc/hostname",
            ),
            ("cw run walk -- npm test", "cw run --in walk -- npm test"),
            (
                "cw --cloud exec -t walk -- htop",
                "cw --cloud exec -t --in walk -- htop",
            ),
            // Today's meaning of a single-word command with its own
            // arguments after `--`: the word names the environment.
            ("cw exec ls -- -la", "cw exec --in ls -- -la"),
            // `--in` already names it: the word is the command's.
            (
                "cw exec --in walk ls -- -la",
                "cw exec --in walk -- ls -- -la",
            ),
            (
                "cw exec --in=walk ls -- -la",
                "cw exec --in=walk -- ls -- -la",
            ),
            // No explicit separator: the words are the command, as before.
            ("cw exec walk cat x", "cw exec -- walk cat x"),
        ] {
            assert_eq!(separated(line).as_deref(), Ok(expected), "{line}");
        }
    }

    /// A word before `--` that names no environment says both readings, so
    /// `cw exec ls -- -la`, which used to run `ls`, is clear (#4701).
    #[test]
    fn a_word_that_names_no_environment_gives_both_readings() {
        let named = NamedEnvironment {
            subcommand: "exec".to_owned(),
            name: "ls".to_owned(),
            command: vec!["-la".to_owned()],
        };
        assert_eq!(
            hint_for(
                anyhow::anyhow!("no cloud environment is named \"ls\""),
                &named
            )
            .to_string(),
            "no environment named ls; to run ls, write `cw exec --in ENV ls -la`"
        );
        assert_eq!(
            hint_for(
                anyhow::anyhow!("no environment is named \"ls\" (`cw ls` lists them)"),
                &named
            )
            .to_string(),
            "no environment named ls; to run ls, write `cw exec --in ENV ls -la`"
        );
        let make = NamedEnvironment {
            subcommand: "run".to_owned(),
            name: "make".to_owned(),
            command: vec!["-j4".to_owned()],
        };
        assert_eq!(
            hint_for(
                anyhow::anyhow!("no cloud environment is named \"make\""),
                &make
            )
            .to_string(),
            "no environment named make; to run make, write `cw run --in ENV make -j4`"
        );
        // A later word that is one of cw's own options keeps one separator.
        let grep = NamedEnvironment {
            subcommand: "exec".to_owned(),
            name: "grep".to_owned(),
            command: vec!["--name".to_owned(), "x".to_owned()],
        };
        assert_eq!(
            hint_for(
                anyhow::anyhow!("no cloud environment is named \"grep\""),
                &grep
            )
            .to_string(),
            "no environment named grep; to run grep, write `cw exec --in ENV -- grep --name x`"
        );
        // Any other failure, or one about another environment, is left alone.
        assert_eq!(
            hint_for(anyhow::anyhow!("permission denied"), &named).to_string(),
            "permission denied"
        );
        assert_eq!(
            hint_for(
                anyhow::anyhow!("no cloud environment is named \"web\""),
                &named
            )
            .to_string(),
            "no cloud environment is named \"web\""
        );
    }

    #[test]
    fn agents_explicit_separators_and_other_commands_are_left_to_clap() {
        for line in [
            "cw run claude --in app",
            "cw run codex --name review -- --full-auto",
            "cw run --in app -- npm test --in x",
            "cw run --agent claude --prompt fix",
            "cw run",
            "cw run --help",
            "cw ls app",
            "cw attach app --session lead",
            "cw run --unknown npm",
        ] {
            assert_eq!(separated(line).as_deref(), Ok(line), "{line}");
        }
    }

    #[test]
    fn an_option_of_cws_after_the_command_is_refused_with_the_line_that_means_it() {
        assert_eq!(
            separated("cw run npm test --in app").unwrap_err(),
            "`--in` goes before the command: `cw run --in app npm test`. To give `--in` to the program instead, put `--` before the command: `cw run -- npm test --in app`"
        );
        assert_eq!(
            separated("cw --local run make --name=dev build").unwrap_err(),
            "`--name` goes before the command: `cw --local run --name=dev make build`. To give `--name` to the program instead, put `--` before the command: `cw --local run -- make --name=dev build`"
        );
        // Already given before the command: the line leaves the copy out.
        assert!(
            separated("cw run --in r1 echo hi --in r1")
                .unwrap_err()
                .starts_with("`--in` goes before the command: `cw run --in r1 echo hi`.")
        );
        assert!(
            separated("cw run npm start --detach")
                .unwrap_err()
                .starts_with("`--detach` goes before the command: `cw run --detach npm start`")
        );
    }

    #[test]
    fn every_separated_line_parses_as_the_explicit_one() {
        use clap::Parser as _;
        let separated = separate_command(
            "cw run --in app npm test -x"
                .split(' ')
                .map(OsString::from)
                .collect(),
        )
        .unwrap();
        let cli = crate::Cli::try_parse_from(separated).unwrap();
        let crate::Command::Run(args) = cli.command else {
            panic!("not cw run");
        };
        assert_eq!(args.environment.as_deref(), Some("app"));
        assert_eq!(args.native_agent, None);
        assert_eq!(args.command, ["npm", "test", "-x"]);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn proxy_run_separates_command_without_double_dash_and_refuses_misplaced_flags() {
        assert_eq!(
            separated("cw proxy run claude").as_deref(),
            Ok("cw proxy run -- claude")
        );
        assert_eq!(
            separated("cw proxy run --local --profile work claude --resume").as_deref(),
            Ok("cw proxy run --local --profile work -- claude --resume")
        );
        assert_eq!(
            separated("cw proxy run --secrets myapp/dev --env-file .env.local pytest -q")
                .as_deref(),
            Ok("cw proxy run --secrets myapp/dev --env-file .env.local -- pytest -q")
        );
        // Explicit `--` leaves flags after it untouched for the child command.
        assert_eq!(
            separated("cw proxy run --profile work -- mytool --profile other").as_deref(),
            Ok("cw proxy run --profile work -- mytool --profile other")
        );
        // Misplaced `cw proxy` flag after COMMAND is refused with the corrected line.
        assert_eq!(
            separated("cw proxy run pytest --profile work").unwrap_err(),
            "`--profile` goes before the command: `cw proxy run --profile work pytest`. To give `--profile` to the program instead, put `--` before the command: `cw proxy run -- pytest --profile work`"
        );
        assert_eq!(
            separated("cw proxy run npm start --env-file .env.local").unwrap_err(),
            "`--env-file` goes before the command: `cw proxy run --env-file .env.local npm start`. To give `--env-file` to the program instead, put `--` before the command: `cw proxy run -- npm start --env-file .env.local`"
        );
    }
}
