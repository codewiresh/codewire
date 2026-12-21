//! Codewire in Herdr (`cw setup herdr [remove]`).
//!
//! Installs, links, or removes the Codewire Herdr plugin (`integrations/herdr`)
//! through the user's installed `herdr` CLI and prints suggested keybindings
//! for Herdr's `config.toml`. Live session status and pane metadata enrichment
//! are handled by [`super::osc_bridge::OscSessionBridge`].

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::Context as _;

use super::{HerdrSetupArgs, HerdrSetupCommand};
use crate::output::{Capabilities, OutputMode, Role, Status, Style};

const HERDR_PLUGIN_SOURCE: &str = "codewiresh/codewire/integrations/herdr";
const HERDR_PLUGIN_ID: &str = "codewire";

/// `cw setup herdr [--link DIR]` and `cw setup herdr remove`: the result on stdout.
pub(crate) fn handle_setup_herdr_command(args: HerdrSetupArgs) -> anyhow::Result<()> {
    let herdr = herdr_program(&|name| std::env::var_os(name))?;
    let outcome = execute(&herdr, &args)?;
    let caps = Capabilities::from_process(OutputMode::Text);
    print!("{}", outcome.render(caps.stdout_style()));
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Installed { source: String },
    Linked { path: String },
    Removed,
}

impl Outcome {
    fn render(&self, style: Style) -> String {
        match self {
            Self::Installed { source } => {
                let source = super::progress::terminal_text(source);
                format!(
                    "{} Installed the Codewire plugin in herdr\n  {}\n\n{} Add a keybinding in herdr's config.toml to open the picker:\n  [[keys.command]]\n  key = \"prefix+c\"\n  type = \"plugin_action\"\n  command = \"codewire.environments\"\n  description = \"Codewire environments & sessions\"\n\n  Remove it with `cw setup herdr remove`.\n",
                    style.status(Status::Done),
                    style.paint(Role::Dim, &source),
                    style.status(Status::Next),
                )
            }
            Self::Linked { path } => {
                let path = super::progress::terminal_text(path);
                format!(
                    "{} Linked the Codewire plugin in herdr\n  {}\n\n{} Add a keybinding in herdr's config.toml to open the picker:\n  [[keys.command]]\n  key = \"prefix+c\"\n  type = \"plugin_action\"\n  command = \"codewire.environments\"\n  description = \"Codewire environments & sessions\"\n\n  Remove it with `cw setup herdr remove`.\n",
                    style.status(Status::Done),
                    style.paint(Role::Dim, &path),
                    style.status(Status::Next),
                )
            }
            Self::Removed => format!(
                "{} Removed the Codewire plugin from herdr\n  {}\n",
                style.status(Status::Done),
                style.paint(Role::Dim, HERDR_PLUGIN_ID),
            ),
        }
    }
}

fn execute(herdr: &Path, args: &HerdrSetupArgs) -> anyhow::Result<Outcome> {
    execute_with(args, |cmd| herdr_run(herdr, cmd))
}

fn execute_with(
    args: &HerdrSetupArgs,
    mut run: impl FnMut(&[&str]) -> anyhow::Result<()>,
) -> anyhow::Result<Outcome> {
    match args.command {
        Some(HerdrSetupCommand::Remove) => {
            run(&["plugin", "remove", HERDR_PLUGIN_ID])?;
            Ok(Outcome::Removed)
        }
        None => {
            if let Some(dir) = &args.link {
                let resolved = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
                let path_str = resolved.to_str().ok_or_else(|| {
                    anyhow::anyhow!(
                        "the path {} is not UTF-8, so `herdr plugin link` cannot receive it",
                        resolved.display()
                    )
                })?;
                run(&["plugin", "link", path_str])?;
                Ok(Outcome::Linked {
                    path: path_str.to_owned(),
                })
            } else {
                run(&["plugin", "install", HERDR_PLUGIN_SOURCE])?;
                Ok(Outcome::Installed {
                    source: HERDR_PLUGIN_SOURCE.to_owned(),
                })
            }
        }
    }
}

fn herdr_run(herdr: &Path, args: &[&str]) -> anyhow::Result<()> {
    let output = crate::process::command(herdr, &[])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("run {}", herdr.display()))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail: Vec<&str> = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if detail.is_empty() {
        anyhow::bail!(
            "herdr {} failed with status {}",
            args.join(" "),
            output.status
        );
    }
    anyhow::bail!("herdr {} failed: {}", args.join(" "), detail.join("; "))
}

/// Finds the `herdr` binary via `HERDR_BIN_PATH` (set inside Herdr panes or
/// tests) or `PATH`.
fn herdr_program(var: &dyn Fn(&str) -> Option<OsString>) -> anyhow::Result<PathBuf> {
    if let Some(explicit) = var("HERDR_BIN_PATH").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Ok(path);
        }
        anyhow::bail!(
            "HERDR_BIN_PATH points to {}, which does not exist; unset it or install herdr, then run `cw setup herdr` again",
            path.display()
        );
    }
    let name = format!("herdr{}", std::env::consts::EXE_SUFFIX);
    if let Some(paths) = var("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(&name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    anyhow::bail!(
        "herdr is not on PATH; install herdr (0.9.0 or later), then run `cw setup herdr` again"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::Charset;

    #[test]
    fn outcome_render_is_plain_without_color_escapes() {
        let style = Style::new(false, Charset::Unicode);
        let installed = Outcome::Installed {
            source: HERDR_PLUGIN_SOURCE.to_owned(),
        }
        .render(style);
        assert!(installed.contains("Installed the Codewire plugin in herdr"));
        assert!(installed.contains(HERDR_PLUGIN_SOURCE));
        assert!(installed.contains("codewire.environments"));
        assert!(installed.contains("cw setup herdr remove"));
        assert!(!installed.contains('\x1b'));

        let removed = Outcome::Removed.render(style);
        assert!(removed.contains("Removed the Codewire plugin from herdr"));
        assert!(!removed.contains('\x1b'));
    }

    #[test]
    fn herdr_program_refuses_when_missing_from_env_and_path() {
        let err = herdr_program(&|_| None).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("herdr is not on PATH"));
        assert!(message.contains("cw setup herdr"));
    }

    #[test]
    fn execute_install_link_and_remove_invoke_expected_herdr_subcommands() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plugin_dir = dir.path().join("plugin");
        std::fs::create_dir(&plugin_dir).expect("mkdir plugin");
        let canonical = std::fs::canonicalize(&plugin_dir).expect("canonicalize");

        let mut recorded: Vec<Vec<String>> = Vec::new();
        let installed = execute_with(
            &HerdrSetupArgs {
                link: None,
                command: None,
            },
            |cmd| {
                recorded.push(cmd.iter().map(|s| (*s).to_owned()).collect());
                Ok(())
            },
        )
        .expect("install");
        assert_eq!(
            installed,
            Outcome::Installed {
                source: HERDR_PLUGIN_SOURCE.to_owned()
            }
        );

        let linked = execute_with(
            &HerdrSetupArgs {
                link: Some(plugin_dir),
                command: None,
            },
            |cmd| {
                recorded.push(cmd.iter().map(|s| (*s).to_owned()).collect());
                Ok(())
            },
        )
        .expect("link");
        assert_eq!(
            linked,
            Outcome::Linked {
                path: canonical.display().to_string()
            }
        );

        let removed = execute_with(
            &HerdrSetupArgs {
                link: None,
                command: Some(HerdrSetupCommand::Remove),
            },
            |cmd| {
                recorded.push(cmd.iter().map(|s| (*s).to_owned()).collect());
                Ok(())
            },
        )
        .expect("remove");
        assert_eq!(removed, Outcome::Removed);

        assert_eq!(
            recorded,
            vec![
                vec![
                    "plugin".to_owned(),
                    "install".to_owned(),
                    HERDR_PLUGIN_SOURCE.to_owned(),
                ],
                vec![
                    "plugin".to_owned(),
                    "link".to_owned(),
                    canonical.display().to_string(),
                ],
                vec![
                    "plugin".to_owned(),
                    "remove".to_owned(),
                    HERDR_PLUGIN_ID.to_owned(),
                ],
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn herdr_run_propagates_stderr_on_failure_and_accepts_success() {
        herdr_run(Path::new("/bin/sh"), &["-c", "exit 0"]).expect("exit 0 succeeds");
        let err = herdr_run(
            Path::new("/bin/sh"),
            &["-c", "echo 'plugin not found' >&2; exit 1"],
        )
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("failed:"));
        assert!(message.contains("plugin not found"));
    }
}
