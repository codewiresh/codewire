//! Environment labels from `cw` (SPEC.md, "Environments", #5804):
//! `--label KEY=VALUE` on `cw create` and `cw ls`, the `Labels:` line of
//! `cw info`, and `cw label`. `cw` checks only that each argument is a
//! `KEY=VALUE` and names its key once; the server or the local supervisor
//! checks the limits and says which label breaks one.

use codewire_project::labels::{LabelChange, Labels};

use super::progress::terminal_text;
use super::*;
use crate::output::{Capabilities, OutputMode, Status, Style};

/// One `KEY=VALUE` argument, refused here when it is not that shape.
pub(crate) fn parse_label(value: &str) -> Result<(String, String), String> {
    match value.split_once('=') {
        Some((key, value)) if !key.is_empty() => Ok((key.to_owned(), value.to_owned())),
        _ => Err("expected KEY=VALUE, such as team=search".to_owned()),
    }
}

/// The labels a command names. A key named twice is refused, since which
/// value was meant is unknown.
pub(crate) fn labels_from_args(pairs: &[(String, String)]) -> anyhow::Result<Labels> {
    let mut labels = Labels::new();
    for (key, value) in pairs {
        if labels.insert(key.clone(), value.clone()).is_some() {
            anyhow::bail!(
                "label {} is given twice; name each key once",
                terminal_text(key)
            );
        }
    }
    Ok(labels)
}

/// `job=nightly, team=search` in key order, or `none`.
pub(crate) fn labels_text<'a>(
    labels: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> String {
    let mut pairs = labels.into_iter().collect::<Vec<_>>();
    if pairs.is_empty() {
        return "none".to_owned();
    }
    pairs.sort();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{}={}", terminal_text(key), terminal_text(value)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// What a list filtered by labels says when nothing matches, and the command
/// that would make something match.
pub(crate) fn no_match_text(filter: &Labels, style: Style) -> String {
    let pairs = filter
        .iter()
        .map(|(key, value)| format!("{}={}", terminal_text(key), terminal_text(value)))
        .collect::<Vec<_>>()
        .join(" ");
    let noun = if filter.len() == 1 { "label" } else { "labels" };
    format!(
        "No environments have the {noun} {pairs}.\n\n{} cw label ENV {pairs}\n",
        style.status(Status::Next)
    )
}

#[derive(Debug, Args)]
pub(crate) struct LabelArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: String,
    #[arg(
        value_name = "KEY=VALUE",
        value_parser = parse_label,
        required_unless_present = "remove",
        help = "A label to set, such as team=search"
    )]
    pub(crate) set: Vec<(String, String)>,
    #[arg(
        long,
        value_name = "KEY",
        help = "Remove the label with this key; repeatable"
    )]
    pub(crate) remove: Vec<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

/// `cw label`: sends exactly the keys named, never the labels read back, so
/// two changes of different keys keep each other's.
pub(crate) async fn handle_label(globals: &Globals, args: LabelArgs) -> anyhow::Result<()> {
    let change = LabelChange {
        set: labels_from_args(&args.set)?,
        remove: args.remove,
        replace: false,
    };
    let target =
        resolve_unified_environment_target(globals, globals.placement, &args.environment, "label")
            .await?;
    let (name, labels) = match target {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        UnifiedEnvironmentTarget::NativeLocal(name) => {
            let labels = update_native_labels(&name, change).await?;
            (name, labels)
        }
        UnifiedEnvironmentTarget::Platform(id) => {
            let (org_id, _, client) = resolve_platform_context(globals).await?;
            let labels = client
                .update_environment_labels(&org_id, &id, change)
                .await?;
            (args.environment, labels)
        }
    };
    print!("{}", labels_result(&name, &labels, args.output)?);
    Ok(())
}

fn labels_result(name: &str, labels: &Labels, output: OutputFormat) -> anyhow::Result<String> {
    Ok(match output {
        OutputFormat::Json => format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "environment": name,
                "labels": labels,
            }))?
        ),
        OutputFormat::Text => format!(
            "Labels of {}: {}\n",
            terminal_text(name),
            labels_text(labels)
        ),
    })
}

/// The `cw ls` empty state under a labels filter, at this terminal.
pub(crate) fn print_no_match(filter: &Labels) {
    let caps = Capabilities::from_process(OutputMode::Text);
    print!("{}", no_match_text(filter, caps.stdout_style()));
}

#[cfg(test)]
mod tests;
