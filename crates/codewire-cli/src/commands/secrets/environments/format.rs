//! Formatting, matrix tables, effective-list output, and delete confirmation
//! for secret project environments.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};

use anyhow::Context as _;
use serde::Serialize;

use super::placement_flag;
use crate::commands::secrets::outcome;
use crate::commands::secrets::progress::terminal_text;
use crate::commands::secrets::storage_placement::StoragePlacement;
use crate::commands::secrets::{OutputFormat, SecretKeyListArgs, SecretProjectEnvDeleteArgs};
use crate::error_report::with_next_step;
use crate::output::{Capabilities, Charset, OutputMode, Status, Style};
use crate::secret_client::{SecretMetadata, SelectedByEnvironment};

#[derive(Debug, Serialize)]
pub(super) struct EnvListRow {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) own_keys: i64,
    pub(super) selected_by: Vec<SelectedByEnvironment>,
}

pub(super) fn print_env_created(
    placement: StoragePlacement,
    project: &str,
    env: &str,
    style: Style,
) {
    let done = style.status(Status::Done);
    let next = style.status(Status::Next);
    let flag = placement_flag(placement);
    let p = terminal_text(project);
    let e = terminal_text(env);
    eprintln!("{done} Environment {e} created in {p}");
    eprintln!("{next} A key only {e} gets: cw secrets {flag} --project={p} --env={e} set KEY");
    eprintln!("{next} Select it:            cw create NAME --secrets {p}/{e}");
}

pub(super) fn print_env_renamed(project: &str, old_name: &str, new_name: &str, style: Style) {
    let done = style.status(Status::Done);
    let p = terminal_text(project);
    let old = terminal_text(old_name);
    let new = terminal_text(new_name);
    eprintln!("{done} Environment {old} renamed to {new} in {p}");
    eprintln!(
        "  Running Sandboxes keep their keys. codewire.yaml files that name {p}/{old} need {p}/{new}."
    );
}

pub(super) fn print_env_deleted(project: &str, env: &str, style: Style) {
    let done = style.status(Status::Done);
    eprintln!(
        "{done} Environment {} deleted from {}",
        terminal_text(env),
        terminal_text(project)
    );
}

pub(super) fn print_env_list(
    placement: StoragePlacement,
    project: &str,
    rows: &[EnvListRow],
    output: OutputFormat,
    style: Style,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(rows)?);
        }
        OutputFormat::Text if rows.is_empty() => {
            let p = terminal_text(project);
            let next = style.status(Status::Next);
            let flag = placement_flag(placement);
            println!("{p} has no environments.");
            println!("{next} cw secrets {flag} projects env create --project={p} NAME");
        }
        OutputFormat::Text => {
            print!("{}", format_env_list_table(rows));
        }
    }
    Ok(())
}

fn format_env_list_table(rows: &[EnvListRow]) -> String {
    let env_width = rows
        .iter()
        .map(|row| terminal_text(&row.name).len())
        .max()
        .unwrap_or(3)
        .max("ENV".len());
    let own_width = rows
        .iter()
        .map(|row| row.own_keys.to_string().len())
        .max()
        .unwrap_or(8)
        .max("OWN KEYS".len());
    let mut out = format!(
        "{:<env_width$}  {:<own_width$}  SELECTED BY\n",
        "ENV", "OWN KEYS"
    );
    for row in rows {
        let selected = format_selected_by(&row.selected_by);
        out.push_str(&format!(
            "{:<env_width$}  {:<own_width$}  {}\n",
            terminal_text(&row.name),
            row.own_keys,
            selected
        ));
    }
    out
}

pub(super) fn format_selected_by(selected: &[SelectedByEnvironment]) -> String {
    if selected.is_empty() {
        return "-".to_owned();
    }
    let shown: Vec<String> = selected
        .iter()
        .take(3)
        .map(|item| terminal_text(&item.name))
        .collect();
    let rest = selected.len().saturating_sub(3);
    if rest > 0 {
        format!("{} +{rest}", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

pub(super) fn confirm_env_delete(
    placement: StoragePlacement,
    project_name: &str,
    env_name: &str,
    own_keys: i64,
    selected_by: &[SelectedByEnvironment],
    args: &SecretProjectEnvDeleteArgs,
    style: Style,
) -> anyhow::Result<bool> {
    let attention = style.status(Status::Attention);
    let key_word = if own_keys == 1 { "key" } else { "keys" };
    if !selected_by.is_empty() && !args.yes {
        let names = format_selected_by(selected_by);
        let verb = if selected_by.len() == 1 {
            "selects"
        } else {
            "select"
        };
        let flag = placement_flag(placement);
        return Err(with_next_step(
            anyhow::anyhow!(
                "environment {env_name} is selected by running Sandbox {names} (deleting it deletes its {own_keys} own {key_word}); pass --yes to delete it"
            ),
            format!(
                "cw secrets {flag} projects env delete --project={project_name} {env_name} --yes  ({names} {verb} it)"
            ),
        ));
    }
    if args.yes {
        if own_keys > 0 || !selected_by.is_empty() {
            let suffix = if selected_by.is_empty() {
                String::new()
            } else {
                let names = format_selected_by(selected_by);
                let verb = if selected_by.len() == 1 {
                    "selects"
                } else {
                    "select"
                };
                format!(" {names} {verb} it.")
            };
            eprintln!(
                "{attention} Deleting {} deletes its {own_keys} own {key_word}.{suffix}",
                terminal_text(env_name)
            );
        }
        return Ok(true);
    }
    if own_keys == 0 {
        return Ok(true);
    }
    anyhow::ensure!(
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        "deleting environment {env_name} (which holds {own_keys} own {key_word}) requires --yes when noninteractive"
    );
    eprintln!(
        "{attention} Deleting {} deletes its {own_keys} own {key_word}.",
        terminal_text(env_name)
    );
    let mut stderr = std::io::stderr().lock();
    write!(
        stderr,
        "Delete environment {} of {}? [y/N] ",
        terminal_text(env_name),
        terminal_text(project_name)
    )
    .context("write confirmation prompt")?;
    stderr.flush().context("flush confirmation prompt")?;
    let mut input = String::new();
    let count = std::io::stdin()
        .lock()
        .take(65)
        .read_line(&mut input)
        .context("read confirmation")?;
    Ok(count > 0 && count < 65 && matches!(input.trim(), "y" | "Y" | "yes" | "Yes" | "YES"))
}

#[derive(Debug, Serialize)]
struct MatrixJsonRow<'a> {
    key: &'a str,
    project: Option<&'a SecretMetadata>,
    environments: BTreeMap<&'a str, Option<&'a SecretMetadata>>,
}

/// Render `--project=NAME list` when the project has one or more environments.
pub(crate) fn print_project_key_matrix(
    project_name: &str,
    project_secrets: &[SecretMetadata],
    environments: &[(String, Vec<SecretMetadata>)],
    args: &SecretKeyListArgs,
) -> anyhow::Result<()> {
    let mut all_keys = BTreeSet::new();
    let proj_by_key: BTreeMap<&str, &SecretMetadata> = project_secrets
        .iter()
        .map(|s| (s.key.as_str(), s))
        .collect();
    all_keys.extend(proj_by_key.keys().copied());
    let env_maps: Vec<(&str, BTreeMap<&str, &SecretMetadata>)> = environments
        .iter()
        .map(|(name, secrets)| {
            let map: BTreeMap<&str, &SecretMetadata> =
                secrets.iter().map(|s| (s.key.as_str(), s)).collect();
            all_keys.extend(map.keys().copied());
            (name.as_str(), map)
        })
        .collect();

    match args.output {
        OutputFormat::Json => {
            let rows: Vec<MatrixJsonRow<'_>> = all_keys
                .iter()
                .map(|&key| {
                    let mut envs = BTreeMap::new();
                    for (env_name, map) in &env_maps {
                        envs.insert(*env_name, map.get(key).copied());
                    }
                    MatrixJsonRow {
                        key,
                        project: proj_by_key.get(key).copied(),
                        environments: envs,
                    }
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
        OutputFormat::Text if all_keys.is_empty() => {
            println!("No secrets in project {project_name:?}.");
        }
        OutputFormat::Text => {
            let caps = Capabilities::from_process(OutputMode::Text);
            print!(
                "{}",
                format_project_key_matrix_table(
                    &all_keys,
                    &proj_by_key,
                    &env_maps,
                    args.verbose,
                    caps.stdout_style(),
                )
            );
        }
    }
    Ok(())
}

pub(super) fn format_project_key_matrix_table(
    all_keys: &BTreeSet<&str>,
    proj_by_key: &BTreeMap<&str, &SecretMetadata>,
    env_maps: &[(&str, BTreeMap<&str, &SecretMetadata>)],
    verbose: bool,
    style: Style,
) -> String {
    let key_width = all_keys
        .iter()
        .map(|k| terminal_text(k).len())
        .max()
        .unwrap_or(3)
        .max("KEY".len());
    let proj_width = "PROJECT".len();
    let env_widths: Vec<usize> = env_maps
        .iter()
        .map(|(name, _)| terminal_text(name).len().max(3))
        .collect();

    let mut out = format!("{:<key_width$}  {:<proj_width$}", "KEY", "PROJECT");
    for ((env_name, _), &width) in env_maps.iter().zip(&env_widths) {
        out.push_str(&format!("  {:<width$}", terminal_text(env_name)));
    }
    out.push_str("  DELIVERY\n");

    let sep = style.separator();
    let present_glyph = style.glyph(Status::Done);
    let inherited_glyph = match style.charset() {
        Charset::Unicode => "·",
        Charset::Ascii => ".",
    };
    for &key in all_keys {
        let proj = proj_by_key.get(key).copied();
        let proj_cell = if proj.is_some() { present_glyph } else { "-" };
        out.push_str(&format!(
            "{:<key_width$}  {:<proj_width$}",
            terminal_text(key),
            proj_cell
        ));
        let mut representative = proj;
        for ((_, map), &width) in env_maps.iter().zip(&env_widths) {
            let env_secret = map.get(key).copied();
            if representative.is_none() {
                representative = env_secret;
            }
            let cell = match (env_secret.is_some(), proj.is_some()) {
                (true, _) => "own",
                (false, true) => inherited_glyph,
                (false, false) => "-",
            };
            out.push_str(&format!("  {:<width$}", cell));
        }
        let delivery = representative
            .map(|secret| outcome::delivery_cell(secret.binding.as_ref(), verbose, sep))
            .unwrap_or_else(|| "plain".to_owned());
        out.push_str(&format!("  {delivery}\n"));
    }
    out
}

#[derive(Debug, Serialize)]
struct EffectiveEnvKeyJson<'a> {
    key: &'a str,
    source: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    created_at: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    updated_at: &'a str,
    binding: &'a Option<crate::secret_client::SecretBindingView>,
}

/// Render `--project=NAME --env=ENV list`: the effective keys a Sandbox
/// selecting `NAME/ENV` receives, with `SOURCE` = `<project>` or `<env>`.
pub(crate) fn print_project_env_effective_list(
    project_name: &str,
    env_name: &str,
    project_secrets: &[SecretMetadata],
    env_secrets: &[SecretMetadata],
    args: &SecretKeyListArgs,
) -> anyhow::Result<()> {
    let mut effective: BTreeMap<&str, (&str, &SecretMetadata)> = BTreeMap::new();
    for secret in project_secrets {
        effective.insert(secret.key.as_str(), (project_name, secret));
    }
    for secret in env_secrets {
        effective.insert(secret.key.as_str(), (env_name, secret));
    }
    let style = Capabilities::from_process(OutputMode::Text).stdout_style();
    let sep = style.separator();
    match args.output {
        OutputFormat::Json => {
            let rows: Vec<EffectiveEnvKeyJson<'_>> = effective
                .iter()
                .map(|(&key, &(source, secret))| EffectiveEnvKeyJson {
                    key,
                    source,
                    created_at: &secret.created_at,
                    updated_at: &secret.updated_at,
                    binding: &secret.binding,
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
        OutputFormat::Text if effective.is_empty() => {
            println!("No secrets in {project_name}{sep}{env_name}.");
        }
        OutputFormat::Text => {
            let now = time::OffsetDateTime::now_utc();
            let key_width = effective
                .keys()
                .map(|k| terminal_text(k).len())
                .max()
                .unwrap_or(3)
                .max("KEY".len());
            let src_width = project_name.len().max(env_name.len()).max("SOURCE".len());
            let mut rows = Vec::with_capacity(effective.len());
            let mut del_width = "DELIVERY".len();
            for (&key, &(source, secret)) in &effective {
                let del = outcome::delivery_cell(secret.binding.as_ref(), args.verbose, sep);
                del_width = del_width.max(del.len());
                let updated = outcome::updated_cell(secret, now);
                rows.push((terminal_text(key), terminal_text(source), del, updated));
            }
            println!(
                "{:<key_width$}  {:<src_width$}  {:<del_width$}  UPDATED",
                "KEY", "SOURCE", "DELIVERY"
            );
            for (key, source, del, updated) in rows {
                println!("{key:<key_width$}  {source:<src_width$}  {del:<del_width$}  {updated}");
            }
        }
    }
    Ok(())
}
