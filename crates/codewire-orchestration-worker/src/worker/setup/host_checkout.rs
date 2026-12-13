//! Shared in-guest repository checkout planning and workspace preparation
//! helpers used by both hosted Sandbox setup and host-placed VM setup (#3609).

pub use super::Repo;
pub use super::clone_failure::{
    CloneFailure, CloneFailureClassifier, CloneTransport, clone_failure_context,
    clone_failure_message,
};
pub use super::github_checkout::{
    Commands as GitHubCommands, commands as github_commands, isolated_https_clone_command,
};
pub use super::ssh_checkout::{
    Command as SshCommand, SSH_REFUSED_EXIT, commands_for_local_vm as local_vm_ssh_commands,
};

/// A clone without managed credentials. `--progress` makes Git write its
/// meters to stderr even though the exec has no terminal.
pub fn plain_clone_command(url: &str, destination: &str) -> Vec<String> {
    vec![
        "git".into(),
        "clone".into(),
        "--progress".into(),
        url.into(),
        destination.into(),
    ]
}

/// Exit status of [`NESTED_CHECKOUT_GUARD`] when the parent tracks the path.
pub const NESTED_CHECKOUT_TRACKED_EXIT: i32 = 3;

/// Before a nested repository's checkout is removed and cloned: the parent's
/// commit must track neither the path nor a file on the way to it, so the
/// removal can never delete the parent's files. The path then goes into the
/// parent's `.git/info/exclude`, which a clone with an empty template lacks.
pub const NESTED_CHECKOUT_GUARD: &str = r#"set -eu
parent=$1 relative=$2
git -C "$parent" rev-parse --verify --quiet HEAD >/dev/null
if [ -n "$(git -C "$parent" ls-tree -r --name-only HEAD -- "$relative")" ]; then exit 3; fi
prefix=
saved_ifs=$IFS
IFS=/
for part in $relative; do
  prefix=${prefix:+$prefix/}$part
  kind=$(git -C "$parent" cat-file -t "HEAD:$prefix" 2>/dev/null || :)
  if [ -n "$kind" ] && [ "$kind" != tree ]; then exit 3; fi
done
IFS=$saved_ifs
mkdir -p "$parent/.git/info"
printf '/%s/
' "$relative" >> "$parent/.git/info/exclude"
"#;

/// Exit status of [`CHECKOUT_PREPARATION`] when the workspace root, a
/// repository's destination, is not empty.
pub const WORKSPACE_ROOT_NOT_EMPTY_EXIT: i32 = 4;

/// Before a repository is cloned, its destination is made empty: an earlier
/// attempt's checkout is removed. The workspace root (`$2`) is never removed
/// or emptied: it is a mount point and may hold the user's files, so a
/// repository there needs it empty already and is refused otherwise (#4027).
pub const CHECKOUT_PREPARATION: &str = r#"set -eu
dir=$1 root=$2
if [ "$dir" = "$root" ]; then
  if [ -n "$(ls -A -- "$dir")" ]; then exit 4; fi
  exit 0
fi
rm -rf -- "$dir"
"#;

pub fn checkout_preparation(dir: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        CHECKOUT_PREPARATION.into(),
        "sh".into(),
        dir.into(),
        codewire_project::WORKSPACE_ROOT.into(),
    ]
}

pub fn nested_checkout_guard(parent: &str, relative: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        NESTED_CHECKOUT_GUARD.into(),
        "sh".into(),
        parent.into(),
        relative.into(),
    ]
}

/// The visible note when a GitHub repository was cloned over HTTPS because
/// GitHub refused the selected SSH key or the repository over SSH.
pub const SSH_FALLBACK_WARNING: &str = "SSH key not accepted by GitHub; cloned over HTTPS";

/// One repository's first clone and, for a GitHub HTTPS source cloned with the
/// selected SSH key, the HTTPS clone to run if GitHub refuses that key.
#[derive(Debug, PartialEq, Eq)]
pub struct ClonePlan {
    pub clone: Vec<String>,
    pub transport: CloneTransport,
    pub https_fallback: Option<(Vec<String>, CloneTransport)>,
}

/// SSH first when its command exists, then the GitHub connection, then an
/// anonymous clone. Only a GitHub HTTPS source cloned over SSH has a fallback:
/// the user's own HTTPS URL, through the bridge when GitHub is selected.
pub fn clone_plan(
    ssh: Option<&SshCommand>,
    github: Option<&GitHubCommands>,
    plain: Vec<String>,
    github_source: bool,
) -> ClonePlan {
    let (https, https_transport) = match github {
        Some(commands) => (commands.clone.clone(), CloneTransport::GitHub),
        None => (
            plain,
            CloneTransport::Anonymous {
                github: github_source,
            },
        ),
    };
    match ssh {
        Some(ssh) => ClonePlan {
            clone: ssh.argv.clone(),
            transport: CloneTransport::Ssh { refused: false },
            https_fallback: ssh.https_fallback.then(|| {
                (
                    https,
                    CloneTransport::HttpsAfterSshRefused {
                        github: github.is_some(),
                    },
                )
            }),
        },
        None => ClonePlan {
            clone: https,
            transport: https_transport,
            https_fallback: None,
        },
    }
}
