//! One-line create-review hint when a local create is about to clone a
//! repository that the current directory is already a checkout of
//! (`docs/journeys/local-vm-mac.md`, `mac-vm-mount-hint`).

use std::path::Path;

use super::PathModeArg;

/// Returns a one-line notice naming `--path-mode mount` when a local create
/// would clone a repository that `source_path` is already a Git checkout of.
///
/// Suppressed when the caller already passed an explicit `--path-mode` (or
/// `workspace.path_mode`), when direct mounts are unavailable, or when
/// `source_path` is not a checkout of any repository being cloned.
pub(super) fn clone_checkout_notice(
    source_path: &Path,
    repositories: &[codewire_project::RepositorySpec],
    requested_mode: Option<PathModeArg>,
    mounts_supported: bool,
) -> Option<String> {
    if requested_mode.is_some() || !mounts_supported || repositories.is_empty() {
        return None;
    }
    if !is_inside_git_checkout(source_path) {
        return None;
    }
    let remote_keys = git_remote_keys(source_path);
    if remote_keys.is_empty() {
        return None;
    }
    let matches_checkout = repositories
        .iter()
        .any(|repo| canonical_repo_key(&repo.source).is_some_and(|key| remote_keys.contains(&key)));
    if !matches_checkout {
        return None;
    }
    let shown = super::display_host_path(source_path);
    Some(format!(
        "{shown} is already a checkout of a repository being cloned; pass --path-mode mount to mount it instead."
    ))
}

fn is_inside_git_checkout(path: &Path) -> bool {
    path.ancestors()
        .any(|dir| dir.join(".git").symlink_metadata().is_ok())
}

fn git_remote_keys(source_path: &Path) -> Vec<String> {
    let Ok(output) = crate::process::command("git", &[])
        .arg("-C")
        .arg(source_path)
        .args(["config", "--get-regexp", r"^remote\..*\.url$"])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let Ok(stdout) = String::from_utf8(output.stdout) else {
        return Vec::new();
    };
    stdout
        .lines()
        .filter_map(|line| line.split_once(char::is_whitespace).map(|(_, url)| url))
        .filter_map(canonical_repo_key)
        .collect()
}

/// Normalizes a Git remote URL (HTTPS, HTTP, SSH, git://, or SCP-style
/// `git@host:org/repo.git`) into a comparable `host/path` key without
/// credentials, default port, trailing slashes, or `.git` suffix.
fn canonical_repo_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (host, path) = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        let (authority, path) = rest.split_once('/')?;
        let host_port = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host)
            .to_ascii_lowercase();
        let host = strip_default_port(&scheme, &host_port).to_owned();
        (host, path)
    } else if let Some((authority, path)) = trimmed.split_once(':')
        && !authority.contains('/')
    {
        let host = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host)
            .to_ascii_lowercase();
        (host, path)
    } else {
        return None;
    };
    let path = normalize_repo_path(path);
    if host.is_empty() || path.is_empty() {
        return None;
    }
    Some(format!("{host}/{path}"))
}

fn strip_default_port<'a>(scheme: &str, host_port: &'a str) -> &'a str {
    let default_port = match scheme {
        "https" => ":443",
        "http" => ":80",
        "ssh" => ":22",
        "git" => ":9418",
        _ => return host_port,
    };
    host_port.strip_suffix(default_port).unwrap_or(host_port)
}

fn normalize_repo_path(path: &str) -> &str {
    let trimmed = path.trim_matches('/');
    let without_git = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    without_git.trim_end_matches('/')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::native::{native_create_summary, sources};

    fn local_create_args(argv: &[&str]) -> Box<crate::commands::EnvCreateArgs> {
        use clap::Parser as _;
        let mut full = vec!["cw", "--local", "create"];
        full.extend_from_slice(argv);
        let (_, _, crate::commands::EnvCommand::Create(args)) =
            crate::commands::env_operation(crate::Cli::try_parse_from(full).unwrap())
        else {
            panic!("expected environment creation");
        };
        args
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = crate::process::command("git", &[])
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    }

    fn init_repo_with_origin(dir: &Path, remote_url: &str) {
        git(dir, &["init", "-q"]);
        git(dir, &["remote", "add", "origin", remote_url]);
    }

    #[test]
    fn canonical_repo_key_matches_equivalent_remote_forms() {
        let expected = Some("github.com/acme/app".to_owned());
        for raw in [
            "https://github.com/acme/app.git",
            "https://github.com/acme/app",
            "https://github.com/acme/app/",
            "https://GitHub.com:443/acme/app.git",
            "https://token@github.com/acme/app.git",
            "git@github.com:acme/app.git",
            "git@github.com:acme/app",
            "ssh://git@github.com/acme/app.git",
            "ssh://git@github.com:22/acme/app.git",
        ] {
            assert_eq!(canonical_repo_key(raw), expected, "for {raw}");
        }
        assert_eq!(
            canonical_repo_key("https://git.example.test:8443/org/repo.git"),
            Some("git.example.test:8443/org/repo".to_owned())
        );
        assert_eq!(canonical_repo_key(""), None);
        assert_eq!(canonical_repo_key("/local/path/only"), None);
    }

    #[test]
    fn create_review_hints_path_mode_mount_when_cloning_current_checkout() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("app");
        std::fs::create_dir(&repo).unwrap();
        init_repo_with_origin(&repo, "git@github.com:acme/app.git");
        std::fs::write(
            repo.join("codewire.yaml"),
            "version: 1\nrepositories:\n  - source: https://github.com/acme/app.git\n    destination: /workspace/app\n",
        )
        .unwrap();

        let args = local_create_args(&["--path", repo.to_str().unwrap()]);
        let review = native_create_summary(&args, &sources::LocalDefault::NoProfiles).unwrap();
        assert!(
            review.contains("clone https://github.com/acme/app.git at /workspace/app"),
            "{review}"
        );
        let hint_lines = review
            .lines()
            .filter(|line| line.contains("--path-mode mount"))
            .collect::<Vec<_>>();
        assert_eq!(
            hint_lines.len(),
            1,
            "expected one-line mount hint in review:\n{review}"
        );
        assert!(
            hint_lines[0].contains("already a checkout of a repository being cloned"),
            "{}",
            hint_lines[0]
        );
        assert!(
            !review.contains('\x1b'),
            "review must stay plain:\n{review}"
        );

        // Explicit --path-mode clone suppresses the hint.
        let explicit_clone =
            local_create_args(&["--path", repo.to_str().unwrap(), "--path-mode", "clone"]);
        let clone_review =
            native_create_summary(&explicit_clone, &sources::LocalDefault::NoProfiles).unwrap();
        assert!(
            !clone_review.contains("--path-mode mount"),
            "{clone_review}"
        );

        // A checkout of a different repository does not trigger the hint.
        let other = temp.path().join("other");
        std::fs::create_dir(&other).unwrap();
        init_repo_with_origin(&other, "git@github.com:acme/other.git");
        std::fs::write(
            other.join("codewire.yaml"),
            "version: 1\nrepositories:\n  - source: https://github.com/acme/app.git\n    destination: /workspace/app\n",
        )
        .unwrap();
        let other_args = local_create_args(&["--path", other.to_str().unwrap()]);
        let other_review =
            native_create_summary(&other_args, &sources::LocalDefault::NoProfiles).unwrap();
        assert!(
            !other_review.contains("--path-mode mount"),
            "{other_review}"
        );
    }

    #[test]
    fn clone_checkout_notice_is_suppressed_when_mounts_unsupported() {
        let temp = tempfile::tempdir().unwrap();
        init_repo_with_origin(temp.path(), "https://github.com/acme/app.git");
        let repos = vec![codewire_project::RepositorySpec {
            source: "https://github.com/acme/app.git".to_owned(),
            branch: String::new(),
            revision: String::new(),
            destination: "/workspace/app".to_owned(),
            known_hosts: Vec::new(),
        }];
        assert!(clone_checkout_notice(temp.path(), &repos, None, true).is_some());
        assert_eq!(
            clone_checkout_notice(temp.path(), &repos, None, false),
            None
        );
    }

    #[test]
    fn create_help_names_both_local_modes_in_one_sentence() {
        let mut cmd = <crate::Cli as clap::CommandFactory>::command();
        let create = cmd
            .find_subcommand_mut("create")
            .expect("create subcommand");
        let help = create.render_long_help().to_string();
        let has_sentence = help.split('.').any(|sentence| {
            sentence.contains("--path-mode mount") && sentence.contains("--path-mode clone")
        });
        assert!(
            has_sentence,
            "expected one sentence naming both --path-mode mount and --path-mode clone in `cw create --help`:\n{help}"
        );
    }
}
