//! Transparent WSL2 delegation for `--local` commands on Windows (#6797).
//!
//! Native `cw.exe` serves all `--cloud` commands directly in PowerShell /
//! Windows Terminal. When a Windows user invokes a `--local` command (or a
//! local-only command such as `cw checkpoint` or `cw mesh`), `cw.exe`
//! delegates to `wsl.exe -- cw ...`, translating Windows host paths into WSL2
//! paths and propagating the Linux `cw` exit status.

// Delegation runs only in cw.exe; elsewhere only the tests reach most of it.
#![cfg_attr(not(windows), allow(dead_code))]

#[cfg(windows)]
use std::ffi::OsString;
use std::fmt;
#[cfg(any(windows, test))]
use std::io;
#[cfg(windows)]
use std::process::Stdio;

use crate::commands::{AliasPlacement, EnvironmentPlacement, SshAlias, SshCommand};
use crate::error_report::with_next_step;
use crate::{Cli, Command};

/// Optional environment variable naming the WSL2 distribution to target
/// (`wsl.exe -d <distro> ...`). When unset, WSL2's default distribution is used.
pub(crate) const WSL_DISTRO_ENV: &str = "CW_WSL_DISTRO";

/// Opt-out environment variable that disables transparent WSL2 delegation.
pub(crate) const NO_WSL_DELEGATE_ENV: &str = "CW_NO_WSL_DELEGATE";

/// Recommended one-line installer command for Linux `cw` inside WSL2.
const WSL_INSTALL_CW_CMD: &str = "wsl -- sh -c \"curl -fsSL https://codewire.sh/install.sh | sh\"";

/// Exit status returned by a delegated `cw` process inside WSL2. The child
/// already printed its own diagnostics, so `cw.exe` exits with this code
/// without printing a duplicate error line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DelegatedExit(pub(crate) i32);

impl fmt::Display for DelegatedExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "delegated WSL2 cw exited with status {}", self.0)
    }
}

impl std::error::Error for DelegatedExit {}

/// Returns the child exit code if `error` represents a delegated WSL2 exit.
pub(crate) fn exit_code(error: &anyhow::Error) -> Option<i32> {
    error.downcast_ref::<DelegatedExit>().map(|exit| exit.0)
}

/// Whether this parsed Windows CLI invocation should transparently delegate
/// to Linux `cw` inside WSL2.
pub(crate) fn should_delegate(cli: &Cli, placement: Option<EnvironmentPlacement>) -> bool {
    if placement == Some(EnvironmentPlacement::Platform) {
        return false;
    }
    if placement == Some(EnvironmentPlacement::Local) {
        return true;
    }
    match &cli.command {
        Command::Checkpoint(_) | Command::Mesh { .. } | Command::RefreshSkills(_) => true,
        Command::Ssh {
            command: SshCommand::KnownHosts(args),
        } => SshAlias::parse(known_hosts_alias(&args.host))
            .is_some_and(|alias| alias.placement == AliasPlacement::Local),
        Command::Shell(args) => args
            .environment
            .as_deref()
            .or(args.in_environment.as_deref())
            .and_then(SshAlias::parse)
            .is_some_and(|alias| alias.placement == AliasPlacement::Local),
        Command::Vscode(args) => args
            .environment
            .as_deref()
            .or(args.in_environment.as_deref())
            .and_then(SshAlias::parse)
            .is_some_and(|alias| alias.placement == AliasPlacement::Local),
        Command::T3(args) => args
            .environment
            .as_deref()
            .or(args.in_environment.as_deref())
            .and_then(SshAlias::parse)
            .is_some_and(|alias| alias.placement == AliasPlacement::Local),
        _ => false,
    }
}

/// The alias OpenSSH passes as `%H`, without a `[alias]:port` wrapper.
fn known_hosts_alias(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .map_or(host, |(alias, _)| alias)
}

/// Returns true if `value` starts with a Windows drive designator (`C:\`, `C:/`,
/// or bare `C:`) or extended path prefix (`\\?\C:\`).
pub(crate) fn is_windows_drive_path(value: &str) -> bool {
    let stripped = value.strip_prefix(r"\\?\").unwrap_or(value);
    let bytes = stripped.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || matches!(bytes[2], b'\\' | b'/'))
}

/// Deterministically translates an absolute Windows or WSL UNC path to a
/// Linux path inside WSL2. Returns `None` for relative paths or paths that are
/// already POSIX paths.
pub(crate) fn translate_windows_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.starts_with('/') || raw.starts_with("~/") {
        return None;
    }

    // WSL UNC paths: `\\wsl.localhost\<Distro>\home\user` or `\\wsl$\<Distro>\home\user`.
    if let Some(rest) = raw.strip_prefix(r"\\").or_else(|| raw.strip_prefix("//")) {
        let normalized = rest.replace('\\', "/");
        let mut segments = normalized.splitn(3, '/');
        let host = segments.next().unwrap_or_default();
        let distro = segments.next().unwrap_or_default();
        if (host.eq_ignore_ascii_case("wsl.localhost") || host.eq_ignore_ascii_case("wsl$"))
            && !distro.is_empty()
        {
            let tail = segments.next().unwrap_or_default().trim_matches('/');
            return Some(if tail.is_empty() {
                "/".to_owned()
            } else {
                format!("/{tail}")
            });
        }
    }

    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    if !is_windows_drive_path(stripped) {
        return None;
    }
    let drive = stripped.as_bytes()[0].to_ascii_lowercase() as char;
    let rest = stripped[2..].replace('\\', "/");
    let trimmed = rest.trim_matches('/');
    if trimmed.is_empty() {
        Some(format!("/mnt/{drive}"))
    } else {
        Some(format!("/mnt/{drive}/{trimmed}"))
    }
}

/// Translates a host path for WSL2: keeps absolute POSIX paths untouched,
/// prefers a live `wslpath` result when available, falls back to deterministic
/// Windows-to-WSL path translation, and normalizes relative path separators.
pub(crate) fn resolve_path_for_wsl(raw: &str, wslpath: &impl Fn(&str) -> Option<String>) -> String {
    if raw.is_empty() || raw.starts_with('/') || raw.starts_with("~/") {
        return raw.to_owned();
    }
    if is_windows_drive_path(raw) || raw.starts_with(r"\\") || raw.starts_with("//") {
        if let Some(translated) = wslpath(raw) {
            return translated;
        }
        if let Some(translated) = translate_windows_path(raw) {
            return translated;
        }
    }
    // Relative Windows path (e.g. `.\subdir\codewire.yaml`): normalize
    // backslashes so Linux `cw` resolves it against the translated `--cd` cwd.
    raw.replace('\\', "/")
}

/// Translates the host-path side of a `--mount HOST:GUEST[:OPTS]` specification.
fn translate_mount_spec(spec: &str, wslpath: &impl Fn(&str) -> Option<String>) -> String {
    // Handle `C:\host\dir:/guest/dir[:ro]` and `\\?\C:\host\dir:/guest/dir[:ro]`
    // without splitting on the drive colon.
    let search_from = if is_windows_drive_path(spec) {
        if spec.starts_with(r"\\?\") { 6 } else { 2 }
    } else {
        0
    };
    let Some(offset) = spec[search_from..].find(':') else {
        return resolve_path_for_wsl(spec, wslpath);
    };
    let split = search_from + offset;
    let host = &spec[..split];
    let rest = &spec[split..];
    format!("{}{rest}", resolve_path_for_wsl(host, wslpath))
}

/// Flags whose values represent host filesystem paths on Windows.
fn is_path_flag(flag: &str) -> bool {
    matches!(
        flag,
        "--path"
            | "--file"
            | "--spec"
            | "--from"
            | "--key-file"
            | "--ca-file"
            | "--ssh-config-file"
            | "--source"
    )
}

/// Whether `arg` looks like a remote `ENV:PATH` reference for `cw cp` rather
/// than a Windows drive path like `C:\file.txt`.
fn is_cp_remote_ref(arg: &str) -> bool {
    !is_windows_drive_path(arg)
        && !arg.starts_with(r"\\")
        && arg
            .split_once(':')
            .is_some_and(|(env, path)| !env.is_empty() && !path.is_empty())
}

/// Translates a `cw.exe` argument vector (including `argv[0]`) into the
/// arguments passed after `wsl.exe ... -- cw`.
pub(crate) fn translate_args_for_wsl(
    argv: &[String],
    wslpath: &impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let user_args = argv.get(1..).unwrap_or(&[]);
    let mut out = Vec::with_capacity(user_args.len());
    let mut subcommand: Option<&str> = None;
    let mut after_double_dash = false;
    let mut index = 0;

    while index < user_args.len() {
        let arg = &user_args[index];
        if after_double_dash {
            out.push(arg.clone());
            index += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            out.push(arg.clone());
            index += 1;
            continue;
        }

        if is_path_flag(arg) {
            out.push(arg.clone());
            if let Some(value) = user_args.get(index + 1) {
                out.push(resolve_path_for_wsl(value, wslpath));
                index += 2;
                continue;
            }
            index += 1;
            continue;
        }

        if let Some((flag, value)) = arg.split_once('=') {
            if is_path_flag(flag) {
                out.push(format!("{flag}={}", resolve_path_for_wsl(value, wslpath)));
                index += 1;
                continue;
            }
            if flag == "--mount" {
                out.push(format!("{flag}={}", translate_mount_spec(value, wslpath)));
                index += 1;
                continue;
            }
        }

        if arg == "--mount" {
            out.push(arg.clone());
            if let Some(value) = user_args.get(index + 1) {
                out.push(translate_mount_spec(value, wslpath));
                index += 2;
                continue;
            }
            index += 1;
            continue;
        }

        if subcommand.is_none() && !arg.starts_with('-') {
            subcommand = Some(arg.as_str());
            out.push(arg.clone());
            index += 1;
            continue;
        }

        if subcommand == Some("cp") && !arg.starts_with('-') && !is_cp_remote_ref(arg) {
            out.push(resolve_path_for_wsl(arg, wslpath));
            index += 1;
            continue;
        }

        out.push(arg.clone());
        index += 1;
    }

    out
}

/// Builds the full argument list for `wsl.exe`.
pub(crate) fn build_wsl_invocation(
    distro: Option<&str>,
    wsl_cwd: Option<&str>,
    cw_program: &str,
    cw_args: &[String],
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(distro) = distro.map(str::trim).filter(|d| !d.is_empty()) {
        args.push("-d".to_owned());
        args.push(distro.to_owned());
    }
    if let Some(cwd) = wsl_cwd.map(str::trim).filter(|c| !c.is_empty()) {
        args.push("--cd".to_owned());
        args.push(cwd.to_owned());
    }
    args.push("--".to_owned());
    args.push(cw_program.to_owned());
    args.extend(cw_args.iter().cloned());
    args
}

/// Probe result before invoking `wsl.exe -- <cw> ...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WslReadiness {
    /// Linux `cw` was resolved inside WSL2 to the given executable path.
    Ready(String),
    WslMissing,
    NoDistroInstalled,
    CwMissingInWsl,
    WslError(String),
}

/// Classifies a failed `wsl.exe` probe or invocation into an actionable
/// readiness state.
pub(crate) fn classify_wsl_probe(status_code: Option<i32>, combined_output: &str) -> WslReadiness {
    let lower = combined_output.to_ascii_lowercase();
    if lower.contains("has no installed distributions")
        || lower.contains("no installed distributions")
        || lower.contains("there is no distribution")
    {
        return WslReadiness::NoDistroInstalled;
    }
    if status_code == Some(127)
        || lower.contains("cw: not found")
        || lower.contains("cw: command not found")
        || lower.contains("execvpe(cw) failed")
    {
        return WslReadiness::CwMissingInWsl;
    }
    WslReadiness::WslError(combined_output.trim().to_owned())
}

/// Converts a non-ready WSL2 state into a user-facing error with a concrete
/// next step (`codewire-cli-design` sentence-case + `→` next step).
pub(crate) fn readiness_error(state: WslReadiness, distro: Option<&str>) -> anyhow::Error {
    match state {
        WslReadiness::Ready(_) => anyhow::anyhow!("WSL2 is ready"),
        WslReadiness::WslMissing => with_next_step(
            anyhow::anyhow!(
                "local environments on Windows require WSL2, but `wsl.exe` was not found; install WSL2, restart Windows, then install Linux `cw` inside WSL2"
            ),
            "wsl --install",
        ),
        WslReadiness::NoDistroInstalled => with_next_step(
            anyhow::anyhow!(
                "local environments on Windows require a WSL2 Linux distribution, but none is installed; install Ubuntu in WSL2, then install Linux `cw` inside it"
            ),
            "wsl --install -d Ubuntu",
        ),
        WslReadiness::CwMissingInWsl => {
            if let Some(distro) = distro.map(str::trim).filter(|d| !d.is_empty()) {
                with_next_step(
                    anyhow::anyhow!(
                        "Linux `cw` is not installed inside WSL2 distribution `{distro}` (`--local` delegates to `cw` in WSL2)"
                    ),
                    format!(
                        "wsl -d {distro} -- sh -c \"curl -fsSL https://codewire.sh/install.sh | sh\""
                    ),
                )
            } else {
                with_next_step(
                    anyhow::anyhow!(
                        "Linux `cw` is not installed inside your default WSL2 distribution (`--local` delegates to `cw` in WSL2)"
                    ),
                    WSL_INSTALL_CW_CMD,
                )
            }
        }
        WslReadiness::WslError(detail) if detail.is_empty() => with_next_step(
            anyhow::anyhow!("WSL2 could not start for `--local`"),
            "wsl --status",
        ),
        WslReadiness::WslError(detail) => with_next_step(
            anyhow::anyhow!("WSL2 could not start for `--local`: {detail}"),
            "wsl --status",
        ),
    }
}

/// Abstraction over `wsl.exe` execution so the entire delegation flow is
/// unit-tested without spawning Windows processes.
#[cfg(any(windows, test))]
pub(crate) trait WslRunner {
    fn probe_cw(&self, distro: Option<&str>) -> WslReadiness;
    fn wslpath(&self, distro: Option<&str>, windows_path: &str) -> Option<String>;
    fn run(&self, wsl_args: &[String]) -> io::Result<i32>;
}

/// Runs the full WSL2 delegation sequence through `runner`.
#[cfg(any(windows, test))]
pub(crate) fn delegate_with(
    argv: &[String],
    cwd: Option<&str>,
    distro: Option<&str>,
    runner: &impl WslRunner,
) -> anyhow::Result<()> {
    let cw_program = match runner.probe_cw(distro) {
        WslReadiness::Ready(path) => path,
        not_ready => return Err(readiness_error(not_ready, distro)),
    };
    let wslpath = |path: &str| runner.wslpath(distro, path);
    let cw_args = translate_args_for_wsl(argv, &wslpath);
    let wsl_cwd = cwd.map(|dir| resolve_path_for_wsl(dir, &wslpath));
    let wsl_args = build_wsl_invocation(distro, wsl_cwd.as_deref(), &cw_program, &cw_args);
    match runner.run(&wsl_args) {
        Ok(0) => Ok(()),
        Ok(code) => Err(DelegatedExit(code).into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(readiness_error(WslReadiness::WslMissing, distro))
        }
        Err(error) => Err(with_next_step(
            anyhow::anyhow!("failed to run `wsl.exe` for `--local`: {error}"),
            "wsl --status",
        )),
    }
}

/// Decodes UTF-16LE output that `wsl.exe` itself sometimes emits on Windows
/// (whereas Linux commands inside WSL2 emit UTF-8).
#[cfg(any(windows, test))]
pub(crate) fn decode_wsl_output(bytes: &[u8]) -> String {
    let looks_utf16le = bytes.len() >= 4
        && bytes.len().is_multiple_of(2)
        && bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count() > bytes.len() / 4;
    if looks_utf16le {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&chunk| u16::from_le_bytes(chunk))
            .collect();
        return String::from_utf16_lossy(&units)
            .trim_start_matches('\u{feff}')
            .to_owned();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(windows)]
struct SystemWslRunner;

#[cfg(windows)]
impl WslRunner for SystemWslRunner {
    fn probe_cw(&self, distro: Option<&str>) -> WslReadiness {
        let mut command = crate::process::command("wsl.exe", &[]);
        if let Some(distro) = distro.map(str::trim).filter(|d| !d.is_empty()) {
            command.args(["-d", distro]);
        }
        command
            .args(["--", "sh", "-lc", "command -v cw"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match command.output() {
            Ok(output) if output.status.success() => {
                let stdout = decode_wsl_output(&output.stdout);
                let resolved = stdout
                    .lines()
                    .rev()
                    .map(str::trim)
                    .find(|line| !line.is_empty())
                    .unwrap_or("cw")
                    .to_owned();
                WslReadiness::Ready(resolved)
            }
            Ok(output) => {
                let mut combined = decode_wsl_output(&output.stderr);
                if combined.trim().is_empty() {
                    combined = decode_wsl_output(&output.stdout);
                }
                let classified = classify_wsl_probe(output.status.code(), &combined);
                // `sh -lc "command -v cw"` exits 1 with empty stderr when WSL2
                // is healthy and simply lacks `cw` on PATH.
                if matches!(&classified, WslReadiness::WslError(detail) if detail.is_empty())
                    && output.status.code() == Some(1)
                {
                    WslReadiness::CwMissingInWsl
                } else {
                    classified
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => WslReadiness::WslMissing,
            Err(error) => WslReadiness::WslError(error.to_string()),
        }
    }

    fn wslpath(&self, distro: Option<&str>, windows_path: &str) -> Option<String> {
        let mut command = crate::process::command("wsl.exe", &[]);
        if let Some(distro) = distro.map(str::trim).filter(|d| !d.is_empty()) {
            command.args(["-d", distro]);
        }
        command
            .args(["--", "wslpath", "-u", windows_path])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let output = command.output().ok()?;
        if !output.status.success() {
            return None;
        }
        let path = String::from_utf8(output.stdout).ok()?;
        let trimmed = path.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    fn run(&self, wsl_args: &[String]) -> io::Result<i32> {
        let status = crate::process::command("wsl.exe", &[])
            .args(wsl_args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        Ok(status.code().unwrap_or(1))
    }
}

/// Transparently delegates the current Windows `cw.exe` invocation to WSL2.
#[cfg(windows)]
pub(crate) fn delegate(args: &[OsString]) -> anyhow::Result<()> {
    if std::env::var_os(NO_WSL_DELEGATE_ENV).is_some_and(|value| !value.is_empty() && value != "0")
    {
        return Err(with_next_step(
            anyhow::anyhow!(
                "local environments on Windows require WSL2, and {NO_WSL_DELEGATE_ENV} disabled delegation"
            ),
            "unset CW_NO_WSL_DELEGATE or pass --cloud",
        ));
    }
    let argv: Vec<String> = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let cwd = std::env::current_dir()
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    let distro = std::env::var(WSL_DISTRO_ENV).ok();
    delegate_with(&argv, cwd.as_deref(), distro.as_deref(), &SystemWslRunner)
}

#[cfg(test)]
mod tests;
