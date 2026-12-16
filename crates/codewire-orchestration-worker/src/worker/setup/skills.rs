//! Confined in-guest repository skill seeding for hosted Sandboxes (#7917).
//!
//! Mirrors the path-confinement, symlink-rejection, regular single-link
//! `SKILL.md`, and size/entry limits of `codewire-local-vmm::skill_snapshot`
//! (`64 MiB`, `100,000` entries) for hosted Sandboxes where repositories are
//! cloned inside the workspace at setup time.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use codewire_project::{CANONICAL_AGENT_IDS, SkillSelection, SkillSource};

use crate::worker::scripts::shell_quote;

/// Maximum total regular-file bytes across all seeded repository skills (64 MiB).
pub const MAXIMUM_HOSTED_SKILL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum total filesystem entries across all seeded repository skills.
pub const MAXIMUM_HOSTED_SKILL_ENTRIES: u64 = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostedSkillPlanError {
    #[error("user skills are local-only and cannot be seeded in hosted Sandboxes")]
    UserSkillUnsupported,
    #[error("repository skill path {0:?} is invalid")]
    InvalidPath(String),
    #[error("repository skill {0:?} does not lie inside any declared repository")]
    OutsideRepositories(String),
    #[error("repository skill {0:?} has an invalid skill name")]
    InvalidName(String),
    #[error("repository skill {0:?} specifies an unsupported agent {1:?}")]
    UnsupportedAgent(String, String),
    #[error("duplicate skill target {0:?} for agent {1:?}")]
    DuplicateProjection(String, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostedSkillProjectionRoot {
    UserHome,
    CodexHome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedSkillProjection {
    pub agent: String,
    pub root: HostedSkillProjectionRoot,
    pub relative_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedSkillSeed {
    pub repo_root: String,
    pub relative_path: String,
    pub skill_name: String,
    pub projections: Vec<HostedSkillProjection>,
}

/// Validates and plans repository skill seeding for a hosted Sandbox.
/// Returns an empty list when `skills` is empty.
pub fn plan_hosted_repository_skills(
    skills: &[SkillSelection],
    repo_destinations: &[String],
    working_directory: &str,
) -> Result<Vec<HostedSkillSeed>, HostedSkillPlanError> {
    if skills.is_empty() {
        return Ok(Vec::new());
    }
    let default_agents: Vec<String> = CANONICAL_AGENT_IDS
        .iter()
        .map(|id| (*id).to_owned())
        .collect();
    let mut seen_projections = BTreeSet::new();
    let mut planned = Vec::with_capacity(skills.len());

    for skill in skills {
        if skill.source != SkillSource::Repository {
            return Err(HostedSkillPlanError::UserSkillUnsupported);
        }
        let rel = Path::new(&skill.reference);
        if skill.reference.is_empty()
            || rel.is_absolute()
            || !rel
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
        {
            return Err(HostedSkillPlanError::InvalidPath(skill.reference.clone()));
        }
        let skill_name = rel
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= 255
                    && *name != "."
                    && *name != ".."
                    && !name
                        .bytes()
                        .any(|b| b == b'/' || b == 0 || b.is_ascii_control())
            })
            .ok_or_else(|| HostedSkillPlanError::InvalidName(skill.reference.clone()))?
            .to_owned();

        let (repo_root, relative_path) =
            resolve_repository_skill_root(&skill.reference, repo_destinations, working_directory)?;

        let agents = if skill.agents.is_empty() {
            &default_agents
        } else {
            &skill.agents
        };
        let mut projections = Vec::with_capacity(agents.len());
        for agent in agents {
            let projection = projection_for_agent(agent, &skill_name).ok_or_else(|| {
                HostedSkillPlanError::UnsupportedAgent(skill.reference.clone(), agent.clone())
            })?;
            if !seen_projections.insert((projection.root, projection.relative_path.clone())) {
                return Err(HostedSkillPlanError::DuplicateProjection(
                    skill_name.clone(),
                    agent.clone(),
                ));
            }
            projections.push(projection);
        }
        planned.push(HostedSkillSeed {
            repo_root,
            relative_path,
            skill_name,
            projections,
        });
    }
    Ok(planned)
}

fn resolve_repository_skill_root(
    reference: &str,
    repo_destinations: &[String],
    working_directory: &str,
) -> Result<(String, String), HostedSkillPlanError> {
    let workspace_joined = Path::new("/workspace").join(reference);
    for dest in repo_destinations {
        if let Ok(stripped) = workspace_joined.strip_prefix(Path::new(dest))
            && !stripped.as_os_str().is_empty()
        {
            return Ok((dest.clone(), stripped.to_string_lossy().into_owned()));
        }
    }
    // Single-repo or working-directory-relative codewire.yaml skill path
    // (e.g. `path: .agents/skills/rust` when the repo is cloned at `/workspace/app`).
    if let Some(dest) = repo_destinations
        .iter()
        .find(|dest| dest.as_str() == working_directory)
        .or_else(|| (repo_destinations.len() == 1).then(|| &repo_destinations[0]))
    {
        return Ok((dest.clone(), reference.to_owned()));
    }
    Err(HostedSkillPlanError::OutsideRepositories(
        reference.to_owned(),
    ))
}

fn projection_for_agent(agent: &str, skill_name: &str) -> Option<HostedSkillProjection> {
    let (root, prefix) = match agent {
        "claude-code" => (HostedSkillProjectionRoot::UserHome, ".claude/skills"),
        "codex" => (HostedSkillProjectionRoot::CodexHome, "skills"),
        "gemini-cli" => (HostedSkillProjectionRoot::UserHome, ".gemini/skills"),
        "kimi-code" => (HostedSkillProjectionRoot::UserHome, ".kimi/skills"),
        "pi" => (HostedSkillProjectionRoot::UserHome, ".pi/agent/skills"),
        "aider" => (HostedSkillProjectionRoot::UserHome, ".aider/skills"),
        _ => return None,
    };
    Some(HostedSkillProjection {
        agent: agent.to_owned(),
        root,
        relative_path: format!("{prefix}/{skill_name}"),
    })
}

/// Builds the confined POSIX `/bin/sh` command that verifies and seeds every
/// planned repository skill into its target agent skill directories.
pub fn build_seed_repository_skills_command(planned: &[HostedSkillSeed]) -> Option<Vec<String>> {
    build_seed_repository_skills_command_with_limits(
        planned,
        MAXIMUM_HOSTED_SKILL_BYTES,
        MAXIMUM_HOSTED_SKILL_ENTRIES,
        None,
    )
}

fn build_seed_repository_skills_command_with_limits(
    planned: &[HostedSkillSeed],
    max_bytes: u64,
    max_entries: u64,
    fixed_home: Option<&str>,
) -> Option<Vec<String>> {
    if planned.is_empty() {
        return None;
    }
    let home_setup = match fixed_home {
        Some(home) => format!("cw_home={}\n", shell_quote(home)),
        None => concat!(
            "cw_home=\"${CODEWIRE_HOME_ROOT:-${HOME:-/home/codewire}}\"\n",
            "case \"$cw_home\" in\n",
            "  /) cw_home='/home/codewire' ;;\n",
            "  /*) case \"$cw_home\" in */../*|*/..) cw_home='/home/codewire' ;; esac ;;\n",
            "  *) cw_home='/home/codewire' ;;\n",
            "esac\n",
        )
        .to_owned(),
    };

    let mut script = format!(
        concat!(
            "set -eu\n",
            "{home_setup}",
            "cw_codex_home=\"${{CODEX_HOME:-$cw_home/.codex}}\"\n",
            "case \"$cw_codex_home\" in\n",
            "  /) cw_codex_home=\"$cw_home/.codex\" ;;\n",
            "  /*) case \"$cw_codex_home\" in */../*|*/..) cw_codex_home=\"$cw_home/.codex\" ;; esac ;;\n",
            "  *) cw_codex_home=\"$cw_home/.codex\" ;;\n",
            "esac\n",
            "cw_total_bytes=0\n",
            "cw_total_entries=0\n",
            "cw_max_bytes={max_bytes}\n",
            "cw_max_entries={max_entries}\n",
            "cw_fail() {{ echo \"codewire skills: $1\" >&2; exit 1; }}\n",
            "cw_walk_and_copy() {{\n",
            "  /bin/mkdir -p -- \"$2\"\n",
            "  /bin/chmod 0755 -- \"$2\"\n",
            "  for entry in \"$1\"/* \"$1\"/.*; do\n",
            "    [ -e \"$entry\" ] || [ -L \"$entry\" ] || continue\n",
            "    base=\"${{entry##*/}}\"\n",
            "    [ \"$base\" = \".\" ] || [ \"$base\" = \"..\" ] && continue\n",
            "    cw_total_entries=$((cw_total_entries + 1))\n",
            "    [ \"$cw_total_entries\" -le \"$cw_max_entries\" ] || cw_fail \"selected skills exceed entry limit\"\n",
            "    [ ! -L \"$entry\" ] || cw_fail \"symlinks are not allowed in repository skill: $entry\"\n",
            "    if [ -d \"$entry\" ]; then\n",
            "      cw_walk_and_copy \"$entry\" \"$2/$base\"\n",
            "    elif [ -f \"$entry\" ]; then\n",
            "      nlink=$(stat -c '%h' -- \"$entry\")\n",
            "      [ \"$nlink\" -eq 1 ] || cw_fail \"hard-linked file is not allowed in repository skill: $entry\"\n",
            "      size=$(stat -c '%s' -- \"$entry\")\n",
            "      cw_total_bytes=$((cw_total_bytes + size))\n",
            "      [ \"$cw_total_bytes\" -le \"$cw_max_bytes\" ] || cw_fail \"selected skills exceed 64 MiB size limit\"\n",
            "      /bin/cp -- \"$entry\" \"$2/$base\"\n",
            "      if [ -x \"$entry\" ]; then /bin/chmod 0555 -- \"$2/$base\"; else /bin/chmod 0444 -- \"$2/$base\"; fi\n",
            "    else\n",
            "      cw_fail \"unsupported file type in repository skill: $entry\"\n",
            "    fi\n",
            "  done\n",
            "}}\n",
            "cw_verify_confined_skill() {{\n",
            "  [ -d \"$1\" ] && [ ! -L \"$1\" ] || cw_fail \"repository root is missing or unsafe: $1\"\n",
            "  cur=\"$1\"\n",
            "  rem=\"$2\"\n",
            "  [ -n \"$rem\" ] || cw_fail \"invalid skill path component\"\n",
            "  while [ -n \"$rem\" ]; do\n",
            "    case \"$rem\" in\n",
            "      */*) part=\"${{rem%%/*}}\"; rem=\"${{rem#*/}}\" ;;\n",
            "      *) part=\"$rem\"; rem=\"\" ;;\n",
            "    esac\n",
            "    [ -n \"$part\" ] && [ \"$part\" != \".\" ] && [ \"$part\" != \"..\" ] || cw_fail \"invalid skill path component\"\n",
            "    cur=\"$cur/$part\"\n",
            "    [ ! -L \"$cur\" ] || cw_fail \"symlink in skill path: $cur\"\n",
            "    [ -d \"$cur\" ] || cw_fail \"missing repository skill directory: $cur\"\n",
            "  done\n",
            "  manifest=\"$cur/SKILL.md\"\n",
            "  [ ! -L \"$manifest\" ] && [ -f \"$manifest\" ] || cw_fail \"skill missing regular SKILL.md: $cur\"\n",
            "  nlink=$(stat -c '%h' -- \"$manifest\")\n",
            "  [ \"$nlink\" -eq 1 ] || cw_fail \"SKILL.md must be a single-link regular file: $cur\"\n",
            "  cw_skill_dir=\"$cur\"\n",
            "}}\n",
            "cw_seed_one() {{\n",
            "  src=\"$1\"\n",
            "  dest=\"$2\"\n",
            "  parent=$(dirname -- \"$dest\")\n",
            "  /bin/mkdir -p -- \"$parent\"\n",
            "  stage=\"$dest.cw-stage.$$\"\n",
            "  /bin/rm -rf -- \"$stage\"\n",
            "  cw_walk_and_copy \"$src\" \"$stage\"\n",
            "  /bin/rm -rf -- \"$dest\"\n",
            "  /bin/mv -- \"$stage\" \"$dest\"\n",
            "}}\n",
        ),
        home_setup = home_setup,
        max_bytes = max_bytes,
        max_entries = max_entries,
    );

    for seed in planned {
        script.push_str(&format!(
            "cw_verify_confined_skill {} {}\n",
            shell_quote(&seed.repo_root),
            shell_quote(&seed.relative_path),
        ));
        for projection in &seed.projections {
            let root_var = match projection.root {
                HostedSkillProjectionRoot::UserHome => "$cw_home",
                HostedSkillProjectionRoot::CodexHome => "$cw_codex_home",
            };
            let rel = &projection.relative_path;
            script.push_str(&format!(
                "cw_seed_one \"$cw_skill_dir\" \"{root_var}/\"{}\n",
                shell_quote(rel),
            ));
        }
    }

    Some(vec!["/bin/sh".to_owned(), "-c".to_owned(), script])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    fn repo_skill(path: &str, agents: &[&str]) -> SkillSelection {
        SkillSelection {
            source: SkillSource::Repository,
            reference: path.to_owned(),
            agents: agents.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn plans_single_repo_and_rejects_user_skills_or_collisions() {
        let planned = plan_hosted_repository_skills(
            &[repo_skill(".agents/skills/rust", &["codex", "claude-code"])],
            &["/workspace/app".to_owned()],
            "/workspace/app",
        )
        .unwrap();
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].repo_root, "/workspace/app");
        assert_eq!(planned[0].relative_path, ".agents/skills/rust");
        assert_eq!(planned[0].projections.len(), 2);

        let user_err = plan_hosted_repository_skills(
            &[SkillSelection {
                source: SkillSource::User,
                reference: "personal".to_owned(),
                agents: Vec::new(),
            }],
            &["/workspace/app".to_owned()],
            "/workspace/app",
        )
        .unwrap_err();
        assert_eq!(user_err, HostedSkillPlanError::UserSkillUnsupported);

        let collision = plan_hosted_repository_skills(
            &[
                repo_skill("a/rust", &["codex"]),
                repo_skill("b/rust", &["codex"]),
            ],
            &["/workspace/app".to_owned()],
            "/workspace/app",
        )
        .unwrap_err();
        assert!(matches!(
            collision,
            HostedSkillPlanError::DuplicateProjection(_, _)
        ));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn seeds_confined_repository_skill_and_rejects_symlinks_missing_manifest_and_oversize() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let home = tmp.path().join("home");
        let skill_dir = repo.join(".agents/skills/rust");
        fs::create_dir_all(skill_dir.join("a_dir/nested")).unwrap();
        fs::create_dir_all(skill_dir.join("refs")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(skill_dir.join("SKILL.md"), b"# Rust skill\n").unwrap();
        fs::write(skill_dir.join("a_dir/nested/deep.txt"), b"deep\n").unwrap();
        fs::write(skill_dir.join("refs/guide.md"), b"guide\n").unwrap();
        fs::write(skill_dir.join("z_sibling.txt"), b"sibling-after-subdirs\n").unwrap();
        fs::write(skill_dir.join(".hidden.txt"), b"hidden\n").unwrap();

        let planned = plan_hosted_repository_skills(
            &[repo_skill(".agents/skills/rust", &["codex", "claude-code"])],
            &[repo.to_string_lossy().into_owned()],
            &repo.to_string_lossy(),
        )
        .unwrap();
        let cmd = build_seed_repository_skills_command_with_limits(
            &planned,
            MAXIMUM_HOSTED_SKILL_BYTES,
            MAXIMUM_HOSTED_SKILL_ENTRIES,
            Some(&home.to_string_lossy()),
        )
        .unwrap();
        let out = Command::new(&cmd[0])
            .args(&cmd[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            // Unsafe relative / traversal CODEX_HOME must fall back to $cw_home/.codex.
            .env("CODEX_HOME", "/tmp/../../unsafe")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(home.join(".codex/skills/rust/SKILL.md")).unwrap(),
            "# Rust skill\n"
        );
        assert_eq!(
            fs::read_to_string(home.join(".codex/skills/rust/a_dir/nested/deep.txt")).unwrap(),
            "deep\n"
        );
        assert_eq!(
            fs::read_to_string(home.join(".codex/skills/rust/z_sibling.txt")).unwrap(),
            "sibling-after-subdirs\n"
        );
        assert_eq!(
            fs::read_to_string(home.join(".codex/skills/rust/.hidden.txt")).unwrap(),
            "hidden\n"
        );
        assert_eq!(
            fs::read_to_string(home.join(".claude/skills/rust/refs/guide.md")).unwrap(),
            "guide\n"
        );
        assert_eq!(
            fs::read_to_string(home.join(".claude/skills/rust/z_sibling.txt")).unwrap(),
            "sibling-after-subdirs\n"
        );

        // Symlink inside skill directory must fail closed.
        symlink("/etc/hosts", skill_dir.join("escape")).unwrap();
        let out_symlink = Command::new(&cmd[0])
            .args(&cmd[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .output()
            .unwrap();
        assert!(!out_symlink.status.success());
        fs::remove_file(skill_dir.join("escape")).unwrap();

        // Size cap violation must fail closed.
        let tiny_cmd = build_seed_repository_skills_command_with_limits(
            &planned,
            4,
            MAXIMUM_HOSTED_SKILL_ENTRIES,
            Some(&home.to_string_lossy()),
        )
        .unwrap();
        let out_oversize = Command::new(&tiny_cmd[0])
            .args(&tiny_cmd[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .output()
            .unwrap();
        assert!(!out_oversize.status.success());

        // Missing SKILL.md must fail closed.
        fs::remove_file(skill_dir.join("SKILL.md")).unwrap();
        let out_missing = Command::new(&cmd[0])
            .args(&cmd[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .output()
            .unwrap();
        assert!(!out_missing.status.success());
    }
}
