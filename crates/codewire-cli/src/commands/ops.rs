//! `cw ops`: inspect, list, resume, and cancel durable orchestration operations
//! (#9012).

use clap::{Args, Subcommand};
use codewire_client::{Operation, OperationDiskState, OperationState};
use serde::Serialize;

use super::*;
use crate::commands::progress::terminal_text;

#[derive(Debug, Args)]
pub(crate) struct OpsArgs {
    #[command(subcommand)]
    pub(crate) command: OpsCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum OpsCommand {
    #[command(about = "Inspect one operation's step progress, disk safety, and safe next actions")]
    Get(OpsTargetArgs),
    #[command(visible_alias = "list", about = "List recent cloud operations")]
    Ls(OpsListArgs),
    #[command(
        about = "Idempotently resume an interrupted or failed operation without duplicating sandboxes"
    )]
    Resume(OpsTargetArgs),
    #[command(about = "Cancel an in-flight operation without modifying the source workspace disk")]
    Cancel(OpsTargetArgs),
}

#[derive(Debug, Args)]
pub(crate) struct OpsTargetArgs {
    #[arg(value_name = "OP_ID", help = "Operation ID (for example `op_…`)")]
    pub(crate) operation_id: String,
    #[arg(
        short = 'o',
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct OpsListArgs {
    #[arg(
        long,
        value_name = "ENV",
        help = "Filter to one environment by name or ID"
    )]
    pub(crate) env: Option<String>,
    #[arg(
        long,
        default_value_t = 50,
        value_parser = clap::value_parser!(i32).range(1..=200),
        help = "Maximum number of operations to list"
    )]
    pub(crate) limit: i32,
    #[arg(
        short = 'o',
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Serialize)]
struct OperationView {
    operation_id: String,
    kind: String,
    subject_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment_name: Option<String>,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_completed_step: Option<String>,
    current_step: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_progress_at: Option<String>,
    disk_state: &'static str,
    safe_next_actions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
    attempts: i32,
    max_attempts: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    completed_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct ResumeOperationView {
    #[serde(flatten)]
    operation: OperationView,
    already_active: bool,
}

#[derive(Debug, Serialize)]
struct CancelOperationView {
    #[serde(flatten)]
    operation: OperationView,
    already_cancelled: bool,
}

fn state_str(state: buffa::EnumValue<OperationState>) -> &'static str {
    match state.as_known() {
        Some(OperationState::Pending) => "pending",
        Some(OperationState::Running) => "running",
        Some(OperationState::Completed) => "completed",
        Some(OperationState::Failed) => "failed",
        Some(OperationState::Cancelled) => "cancelled",
        Some(OperationState::Unspecified) | None => "unknown",
    }
}

fn disk_state_str(disk_state: buffa::EnumValue<OperationDiskState>) -> &'static str {
    match disk_state.as_known() {
        Some(OperationDiskState::Intact) => "intact",
        Some(OperationDiskState::Unchanged) => "unchanged",
        Some(OperationDiskState::PartiallyWritten) => "partially_written",
        Some(OperationDiskState::Unknown) | Some(OperationDiskState::Unspecified) | None => {
            "unknown"
        }
    }
}

fn format_timestamp(ts: Option<&buffa_types::Timestamp>) -> Option<String> {
    let ts = ts?;
    let dt = time::OffsetDateTime::from_unix_timestamp(ts.seconds).ok()?;
    let dt = dt.replace_nanosecond(u32::try_from(ts.nanos).ok()?).ok()?;
    dt.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

fn non_empty(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

impl From<&Operation> for OperationView {
    fn from(op: &Operation) -> Self {
        Self {
            operation_id: op.id.clone(),
            kind: op.kind.clone(),
            subject_id: op.subject_id.clone(),
            environment_id: non_empty(&op.environment_id),
            environment_name: non_empty(&op.environment_name),
            state: state_str(op.state),
            last_completed_step: non_empty(&op.last_completed_step),
            current_step: op.current_step.clone(),
            last_progress_at: format_timestamp(op.last_progress_at.as_option()),
            disk_state: disk_state_str(op.disk_state),
            safe_next_actions: op.safe_next_actions.clone(),
            failure_code: non_empty(&op.failure_code),
            last_error: non_empty(&op.last_error),
            attempts: op.attempts,
            max_attempts: op.max_attempts,
            created_at: format_timestamp(op.created_at.as_option()),
            updated_at: format_timestamp(op.updated_at.as_option()),
            completed_at: format_timestamp(op.completed_at.as_option()),
        }
    }
}

fn render_operation_detail(op: &Operation, style: crate::output::Style) -> String {
    let view = OperationView::from(op);
    let mut lines = vec![
        format!("Operation {}", terminal_text(&view.operation_id)),
        format!("  Kind:                 {}", terminal_text(&view.kind)),
        format!("  State:                {}", view.state),
        format!(
            "  Last completed step:  {}",
            view.last_completed_step.as_deref().unwrap_or("-")
        ),
        format!(
            "  Current step:         {}",
            terminal_text(&view.current_step)
        ),
        format!(
            "  Last progress:        {}",
            view.last_progress_at.as_deref().unwrap_or("-")
        ),
        format!("  Disk state:           {}", view.disk_state),
    ];
    if let Some(env_name) = view.environment_name.as_deref() {
        lines.push(format!(
            "  Environment:          {}",
            terminal_text(env_name)
        ));
    } else if let Some(env_id) = view.environment_id.as_deref() {
        lines.push(format!("  Environment:          {}", terminal_text(env_id)));
    }
    if let Some(code) = view.failure_code.as_deref() {
        lines.push(format!("  Failure code:         {}", terminal_text(code)));
    }
    if let Some(err) = view.last_error.as_deref() {
        lines.push(format!("  Last error:           {}", terminal_text(err)));
    }
    if !view.safe_next_actions.is_empty() {
        lines.push(format!(
            "  Safe next actions:    {}",
            view.safe_next_actions.join(", ")
        ));
    }
    if let Some(hint) = next_command_hint(&view) {
        lines.push(
            crate::output::render_next(&hint, style)
                .trim_end_matches('\n')
                .to_owned(),
        );
    }
    lines.join("\n")
}

fn next_command_hint(view: &OperationView) -> Option<String> {
    if view.safe_next_actions.iter().any(|a| a == "retry") {
        Some(format!("cw ops resume {}", view.operation_id))
    } else if view.safe_next_actions.iter().any(|a| a == "cancel") {
        Some(format!(
            "cw ops get {}  (or `cw ops cancel {}`)",
            view.operation_id, view.operation_id
        ))
    } else if view.safe_next_actions.iter().any(|a| a == "start") {
        view.environment_name
            .as_deref()
            .or(view.environment_id.as_deref())
            .map(|env| format!("cw start {env}"))
    } else {
        None
    }
}

fn render_operations_list(ops: &[Operation]) -> String {
    if ops.is_empty() {
        return "No operations found.".to_owned();
    }
    let mut lines = vec![format!(
        "{:<35}  {:<18}  {:<10}  {:<17}  {:<16}  ENVIRONMENT",
        "OPERATION", "KIND", "STATE", "DISK", "STEP"
    )];
    for op in ops {
        let view = OperationView::from(op);
        let env_label = view
            .environment_name
            .as_deref()
            .or(view.environment_id.as_deref())
            .unwrap_or("-");
        lines.push(format!(
            "{:<35}  {:<18}  {:<10}  {:<17}  {:<16}  {}",
            terminal_text(&view.operation_id),
            terminal_text(&view.kind),
            view.state,
            view.disk_state,
            terminal_text(&view.current_step),
            terminal_text(env_label),
        ));
    }
    lines.join("\n")
}

pub(crate) async fn handle_ops_command(globals: &Globals, args: OpsArgs) -> anyhow::Result<()> {
    if globals.placement == Some(EnvironmentPlacement::Local) {
        anyhow::bail!("`cw ops` inspects cloud operations; omit `--local` or pass `--cloud`");
    }
    let (org_id, _, client) = resolve_platform_context(globals).await?;
    let caps = crate::output::Capabilities::from_process(crate::output::OutputMode::Text);
    let style = caps.stdout_style();
    match args.command {
        OpsCommand::Get(target) => {
            let op = client.get_operation(&org_id, &target.operation_id).await?;
            match target.output {
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&OperationView::from(&op))?
                    );
                    Ok(())
                }
                OutputFormat::Text => {
                    println!("{}", render_operation_detail(&op, style));
                    Ok(())
                }
            }
        }
        OpsCommand::Ls(list) => {
            let ops = client
                .list_operations(&org_id, list.env.as_deref(), list.limit)
                .await?;
            match list.output {
                OutputFormat::Json => {
                    let views: Vec<OperationView> = ops.iter().map(OperationView::from).collect();
                    println!("{}", serde_json::to_string_pretty(&views)?);
                    Ok(())
                }
                OutputFormat::Text => {
                    println!("{}", render_operations_list(&ops));
                    Ok(())
                }
            }
        }
        OpsCommand::Resume(target) => {
            let (op, already_active) = client
                .resume_operation(&org_id, &target.operation_id)
                .await?;
            match target.output {
                OutputFormat::Json => {
                    let payload = ResumeOperationView {
                        operation: OperationView::from(&op),
                        already_active,
                    };
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                    Ok(())
                }
                OutputFormat::Text => {
                    let heading = if already_active {
                        format!(
                            "Operation {} is already active (no duplicate created).",
                            terminal_text(&op.id)
                        )
                    } else {
                        format!("Resumed operation {}.", terminal_text(&op.id))
                    };
                    println!(
                        "{} {}\n{}",
                        style.glyph(crate::output::Status::Done),
                        heading,
                        render_operation_detail(&op, style)
                    );
                    Ok(())
                }
            }
        }
        OpsCommand::Cancel(target) => {
            let (op, already_cancelled) = client
                .cancel_operation(&org_id, &target.operation_id)
                .await?;
            match target.output {
                OutputFormat::Json => {
                    let payload = CancelOperationView {
                        operation: OperationView::from(&op),
                        already_cancelled,
                    };
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                    Ok(())
                }
                OutputFormat::Text => {
                    let heading = if already_cancelled {
                        format!("Operation {} was already cancelled.", terminal_text(&op.id))
                    } else {
                        format!("Cancelled operation {}.", terminal_text(&op.id))
                    };
                    println!(
                        "{} {}\n{}",
                        style.glyph(crate::output::Status::Done),
                        heading,
                        render_operation_detail(&op, style)
                    );
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct Probe {
        #[command(subcommand)]
        command: OpsCommand,
    }

    #[test]
    fn parses_ops_subcommands_and_flags() {
        let get = Probe::try_parse_from(["ops", "get", "op_1234", "-o", "json"]).unwrap();
        assert!(matches!(
            get.command,
            OpsCommand::Get(OpsTargetArgs {
                ref operation_id,
                output: OutputFormat::Json,
            }) if operation_id == "op_1234"
        ));

        let ls = Probe::try_parse_from(["ops", "ls", "--env", "app", "-o", "json"]).unwrap();
        assert!(matches!(
            ls.command,
            OpsCommand::Ls(OpsListArgs {
                ref env,
                output: OutputFormat::Json,
                ..
            }) if env.as_deref() == Some("app")
        ));

        let resume = Probe::try_parse_from(["ops", "resume", "op_1234"]).unwrap();
        assert!(matches!(resume.command, OpsCommand::Resume(_)));

        let cancel = Probe::try_parse_from(["ops", "cancel", "op_1234"]).unwrap();
        assert!(matches!(cancel.command, OpsCommand::Cancel(_)));
    }

    #[test]
    fn plain_text_render_has_no_ansi_escapes_and_shows_disk_safety() {
        let op = Operation {
            id: "op_abcdef123456".into(),
            kind: "snapshot_capture".into(),
            subject_id: "snap_1".into(),
            environment_id: "env_1".into(),
            environment_name: "app".into(),
            state: OperationState::Failed.into(),
            last_completed_step: "capture_raw".into(),
            current_step: "clear".into(),
            disk_state: OperationDiskState::Unchanged.into(),
            safe_next_actions: vec!["retry".into(), "start".into()],
            failure_code: "clearing_failed".into(),
            last_error: "clearing pod exited non-zero".into(),
            attempts: 3,
            max_attempts: 10,
            ..Default::default()
        };
        let plain_style = crate::output::Style::new(false, crate::output::Charset::Ascii);
        let rendered = render_operation_detail(&op, plain_style);
        assert!(
            !rendered.contains('\x1b'),
            "plain output must have no ANSI escapes"
        );
        assert!(rendered.contains("op_abcdef123456"));
        assert!(rendered.contains("Disk state:           unchanged"));
        assert!(rendered.contains("Last completed step:  capture_raw"));
        assert!(rendered.contains("Failure code:         clearing_failed"));
        assert!(rendered.contains("cw ops resume op_abcdef123456"));
    }

    #[test]
    fn empty_ops_list_prints_friendly_message() {
        assert_eq!(render_operations_list(&[]), "No operations found.");
    }
}
