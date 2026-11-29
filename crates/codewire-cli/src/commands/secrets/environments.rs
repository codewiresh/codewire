//! Named environments under a secret project (`cw secrets projects env …` and
//! `cw secrets --project=NAME --env=ENV …`, #6314).

mod format;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod local;
mod platform;
#[cfg(test)]
mod tests;

pub(crate) use format::print_project_key_matrix;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use local::{
    handle_local_project_env_command, handle_local_project_env_key_command,
    resolve_local_project_environment,
};
pub(crate) use platform::{
    handle_platform_project_env_command, handle_platform_project_env_key_command,
    resolve_platform_project_environment,
};

use super::storage_placement::StoragePlacement;
use crate::error_report::with_next_step;

const ENV_NAME_ERROR: &str = "An environment name starts with a letter or digit and has only letters, digits, -, _ and ., up to 64";

pub(crate) fn parse_secret_project_environment_name(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    codewire_workload_secrets::validate_secret_project_environment_name(trimmed)
        .map_err(|_| ENV_NAME_ERROR.to_owned())?;
    Ok(trimmed.to_owned())
}

pub(crate) fn env_without_project_error() -> anyhow::Error {
    anyhow::anyhow!("--env names an environment of a project; add --project=NAME")
}

/// Suggest the closest existing environment name (edit distance <= 2 or
/// case-insensitive prefix match) for an unknown `--env` / `ENV` argument.
pub(crate) fn suggest_environment_name<'a>(
    requested: &str,
    existing: &'a [String],
) -> Option<&'a str> {
    let target = requested.to_ascii_lowercase();
    let mut best: Option<(usize, &'a str)> = None;
    for candidate in existing {
        let lower = candidate.to_ascii_lowercase();
        let distance = levenshtein(&target, &lower);
        let threshold = if target.len() <= 3 { 1 } else { 2 };
        if distance <= threshold || (target.len() >= 2 && lower.starts_with(&target)) {
            let score = distance.min(if lower.starts_with(&target) {
                1
            } else {
                distance
            });
            if best.is_none_or(|(best_score, _)| score < best_score) {
                best = Some((score, candidate.as_str()));
            }
        }
    }
    best.map(|(_, name)| name)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0; b_chars.len() + 1];
    for (i, ca) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

pub(crate) fn unknown_environment_error(
    placement: StoragePlacement,
    project_name: &str,
    requested: &str,
    existing: &[String],
) -> anyhow::Error {
    let next = if let Some(suggestion) = suggest_environment_name(requested, existing) {
        format!("did you mean {suggestion}?")
    } else {
        let flag = placement_flag(placement);
        format!("cw secrets {flag} projects env list --project={project_name}")
    };
    with_next_step(
        anyhow::anyhow!("project {project_name} has no environment named {requested}"),
        next,
    )
}

fn taken_environment_error(project_name: &str, name: &str) -> anyhow::Error {
    anyhow::anyhow!("project {project_name} already has an environment named {name}")
}

fn placement_flag(placement: StoragePlacement) -> &'static str {
    match placement {
        StoragePlacement::Local => "--local",
        StoragePlacement::Platform => "--cloud",
    }
}

fn is_cloud_conflict(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<codewire_client::ClientError>()
            .is_some_and(|err| err.code() == codewire_client::ErrorCode::AlreadyExists)
    })
}
