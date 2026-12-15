//! Phase 1 multi-agent orchestration CLI handlers (`cw report`, extended
//! `cw inbox --unread/--all/--ack/--ack-all`, `cw wait --inbox`, and
//! `cw wait --any --message`) (#7785).

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use futures::future::select_all;
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use super::mailbox::{
    AckOutcome, EnvironmentMailbox, InboxCursor, MailboxEntry, MailboxFilter, NewMailboxReport,
    SCOPE_ALL, is_session_message_acked, local_vm_mailbox_root, platform_cursor_root,
};
use super::*;
use crate::commands::progress::terminal_text;
use crate::commands::report_types::{
    MAX_WAIT_ANY_MESSAGES, ReportStatus, parse_meta_pairs, validate_report_text,
};
use crate::commands::{InboxArgs, ReportArgs, WaitArgs};
use crate::error_report::with_next_step;
use crate::output::{Capabilities, OutputMode, Status};

const DEFAULT_INBOX_LIMIT: usize = 20;
const MAX_INBOX_LIMIT: usize = 100;
const INBOX_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(150);

/// Parsed target peer and text for `cw report [PEER] --status ... TEXT`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ReportTarget<'a> {
    pub(crate) environment: Option<&'a str>,
    pub(crate) text: String,
}

impl ReportArgs {
    pub(crate) fn target(&self) -> ReportTarget<'_> {
        let (environment, words) = match (
            self.in_environment.as_deref().and_then(trimmed_str),
            self.positionals.as_slice(),
        ) {
            (Some(env), words) => (Some(env), words),
            (None, [env, words @ ..]) if !words.is_empty() => (Some(env.as_str()), words),
            (None, words) => (None, words),
        };
        ReportTarget {
            environment,
            text: words.join(" "),
        }
    }
}

/// Unified entry shown by `cw inbox --unread` / `--all` / `cw wait --inbox`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct UnifiedInboxEntry {
    pub(crate) id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) seq: Option<u64>,
    pub(crate) source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) session_id: Option<String>,
    pub(crate) from_peer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) from_session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) status: Option<ReportStatus>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) metadata: BTreeMap<String, String>,
    pub(crate) state: String,
    pub(crate) text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reply_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error_reason: Option<String>,
    pub(crate) created_at: String,
    pub(crate) acked: bool,
}

impl UnifiedInboxEntry {
    fn from_mailbox(entry: MailboxEntry, acked: bool) -> Self {
        Self {
            id: entry.id,
            seq: Some(entry.seq),
            source: "mailbox",
            session_id: entry.to_session,
            from_peer: entry.from_peer,
            from_session: entry.from_session,
            status: Some(entry.status),
            metadata: entry.metadata,
            state: "delivered".to_owned(),
            text: entry.text,
            reply_text: None,
            error_reason: None,
            created_at: entry.created_at,
            acked,
        }
    }

    fn from_message_record(record: MessageRecord, acked: bool) -> Self {
        let from_peer = record
            .source
            .as_ref()
            .map(|src| src.session_id.clone())
            .unwrap_or_else(|| "session".to_owned());
        Self {
            id: record.id.clone(),
            seq: None,
            source: "session",
            session_id: Some(record.target_session_id.clone()),
            from_peer,
            from_session: record.source.as_ref().map(|src| src.session_id.clone()),
            status: None,
            metadata: BTreeMap::new(),
            state: state_label(&record),
            text: record.text,
            reply_text: record.result,
            error_reason: record.error,
            created_at: record.created_at,
            acked,
        }
    }
}

/// True when `cw inbox` uses any #7785 orchestration mode (passive mailbox,
/// unread filter, environment-wide `--all`, status/from filter, or explicit
/// `--ack` / `--ack-all`). Legacy `cw inbox ENV --session S` stays untouched.
pub(crate) fn inbox_uses_orchestration_mode(args: &InboxArgs) -> bool {
    args.unread
        || args.all
        || !args.ack.is_empty()
        || args.ack_all
        || args.status.is_some()
        || args.from.is_some()
        || args.limit.is_some()
        || args.session.is_none()
}

/// Resolves the owner-private mailbox store for an environment target.
fn mailbox_for_target(target: &EnvironmentSessionTarget) -> anyhow::Result<EnvironmentMailbox> {
    match target {
        EnvironmentSessionTarget::Host { environment, .. } => {
            Ok(EnvironmentMailbox::new(environment.root()))
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        EnvironmentSessionTarget::NativeLocal { environment_id, .. } => Ok(
            EnvironmentMailbox::new(local_vm_mailbox_root(environment_id)?),
        ),
        EnvironmentSessionTarget::Platform { environment_id, .. } => Ok(EnvironmentMailbox::new(
            platform_cursor_root(environment_id)?,
        )),
    }
}

fn default_report_peer_from_env() -> Option<String> {
    for var in ["CW_PARENT_ENVIRONMENT", "CW_COORDINATOR_PEER"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn resolve_sender_identity(explicit_from: Option<&str>) -> (String, Option<String>) {
    let from_peer = explicit_from
        .and_then(trimmed_str)
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("CW_ENVIRONMENT")
                .ok()
                .and_then(|v| trimmed_str(&v).map(str::to_owned))
        })
        .unwrap_or_else(|| "local".to_owned());
    let from_session = std::env::var("CW_SESSION_ID")
        .ok()
        .and_then(|v| trimmed_str(&v).map(str::to_owned));
    (from_peer, from_session)
}

/// Handles `cw report [PEER] --status <enum> [--meta k=v] TEXT`.
pub(crate) async fn handle_report_command(
    globals: &Globals,
    args: ReportArgs,
) -> anyhow::Result<()> {
    if crate::commands::mesh_peer::try_handle_sandbox_report(globals, &args).await? {
        return Ok(());
    }
    let parsed = args.target();
    let text = validate_report_text(&parsed.text).map_err(|err| {
        with_next_step(
            anyhow::anyhow!("{err}"),
            "cw report PEER --status done \"Summary of completed work\"",
        )
    })?;
    let metadata = parse_meta_pairs(&args.meta)?;
    let request_id = match args.request_id.as_deref().and_then(trimmed_str) {
        Some(raw) => canonical_uuid(raw)?,
        None => Uuid::new_v4().hyphenated().to_string(),
    };

    let fallback_peer = if parsed.environment.is_none() {
        default_report_peer_from_env()
    } else {
        None
    };
    let target_ref = parsed.environment.or(fallback_peer.as_deref());
    let target = resolve_environment_session_target(globals, target_ref).await?;
    let to_peer = dispatch::environment_name(&target);
    let (from_peer, from_session) = resolve_sender_identity(args.from.as_deref());

    ensure_report_target_online(&target, &to_peer, &request_id).await?;
    let mailbox = mailbox_for_target(&target)?;
    let outcome = mailbox.append(NewMailboxReport {
        request_id,
        from_peer,
        from_session,
        to_peer: to_peer.clone(),
        to_session: args.session.clone(),
        status: args.status,
        text: text.to_owned(),
        metadata,
    })?;

    render_report_delivery(&outcome.entry, outcome.deduplicated, args.output)
}

async fn ensure_report_target_online(
    target: &EnvironmentSessionTarget,
    to_peer: &str,
    request_id: &str,
) -> anyhow::Result<()> {
    match target {
        EnvironmentSessionTarget::Host { environment, .. } => {
            if environment.state != "running" {
                return Err(with_next_step(
                    anyhow::anyhow!(
                        "coordinator environment {to_peer} is {} (target_offline; reports are not buffered while offline)",
                        environment.state
                    ),
                    format!(
                        "cw start {to_peer} && cw report {to_peer} --request-id {request_id} --status ..."
                    ),
                ));
            }
            Ok(())
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        EnvironmentSessionTarget::NativeLocal { environment_id, .. } => {
            let env = native_environment(environment_id).await?.ok_or_else(|| {
                anyhow::anyhow!("coordinator local VM {to_peer} not found (target_offline)")
            })?;
            let running =
                env.state == codewire_local_vmm::control::v1::EnvironmentState::Running as i32;
            if !running {
                return Err(with_next_step(
                    anyhow::anyhow!(
                        "coordinator local VM {to_peer} is not running (target_offline; reports are not buffered while offline)"
                    ),
                    format!(
                        "cw start {to_peer} && cw report {to_peer} --request-id {request_id} --status ..."
                    ),
                ));
            }
            Ok(())
        }
        EnvironmentSessionTarget::Platform { .. } => {
            anyhow::bail!(
                "cloud and cross-placement `cw report` delivery is pending Phase 2 MeshPeerService support; local and trusted-host targets are supported now"
            )
        }
    }
}

fn render_report_delivery(
    entry: &MailboxEntry,
    deduplicated: bool,
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "delivery": "mailbox",
                    "id": entry.id,
                    "seq": entry.seq,
                    "request_id": entry.request_id,
                    "from_peer": entry.from_peer,
                    "from_session": entry.from_session,
                    "to_peer": entry.to_peer,
                    "to_session": entry.to_session,
                    "status": entry.status,
                    "text": entry.text,
                    "metadata": entry.metadata,
                    "fingerprint_sha256": entry.fingerprint_sha256,
                    "created_at": entry.created_at,
                    "deduplicated": deduplicated,
                }))?
            );
        }
        OutputFormat::Text => {
            print!("{}", format_report_delivery_text(entry, deduplicated));
        }
    }
    Ok(())
}

pub(crate) fn format_report_delivery_text(entry: &MailboxEntry, deduplicated: bool) -> String {
    let style = Capabilities::from_process(OutputMode::Text).stdout_style();
    let suffix = if deduplicated { " · deduplicated" } else { "" };
    format!(
        "{} Report {} delivered to {} ({}, seq #{}{suffix})\n{} cw inbox {} --unread --all\n",
        style.status(Status::Done),
        terminal_text(&entry.id),
        terminal_text(&entry.to_peer),
        entry.status,
        entry.seq,
        style.status(Status::Next),
        terminal_text(&entry.to_peer),
    )
}

/// Handles `cw inbox` in #7785 orchestration mode (unread filtering,
/// environment-wide `--all`, status/from filters, and explicit `--ack` / `--ack-all`).
pub(crate) async fn handle_inbox_extended(
    globals: &Globals,
    args: InboxArgs,
) -> anyhow::Result<()> {
    let env_ref = flat::select_environment(
        "inbox",
        args.environment.clone(),
        args.in_environment.clone(),
        &args.retired_session,
    )?;
    let target = resolve_environment_session_target(globals, env_ref.as_deref()).await?;
    let env_name = dispatch::environment_name(&target);
    let mailbox = mailbox_for_target(&target)?;

    let scope = match args.session.as_deref().and_then(trimmed_str) {
        Some(sess) => match select_environment_session(&target, Some(sess)).await? {
            SessionSelection::Select(view) => view.session_id,
            SessionSelection::Create => anyhow::bail!("session {sess:?} not found"),
        },
        None => SCOPE_ALL.to_owned(),
    };

    if !args.ack.is_empty() {
        let outcome = mailbox.ack_ids(&scope, &args.ack)?;
        return render_ack_outcome(&env_name, &outcome, args.output);
    }
    if args.ack_all {
        let include_sessions = args.all || args.session.is_some();
        let (session_ids, max_ts) = if include_sessions {
            collect_host_session_ack_targets(&target, args.session.as_deref())?
        } else {
            (Vec::new(), None)
        };
        let outcome = mailbox.ack_all(&scope, &session_ids, max_ts.as_deref())?;
        return render_ack_outcome(&env_name, &outcome, args.output);
    }

    let limit = args
        .limit
        .map(|n| n.clamp(1, MAX_INBOX_LIMIT))
        .unwrap_or(DEFAULT_INBOX_LIMIT);
    let include_sessions = args.all || args.session.is_some();
    let filter = MailboxFilter {
        unread_only: args.unread,
        status: args.status,
        from_peer: args.from.clone(),
        session: args.session.as_deref().map(|_| scope.clone()),
    };

    let (all_matching, cursor) =
        collect_unified_inbox(&target, &mailbox, &scope, &filter, include_sessions)?;
    let total_matching = all_matching.len();
    let unread_count = all_matching.iter().filter(|e| !e.acked).count();
    let start = total_matching.saturating_sub(limit);
    let entries = &all_matching[start..];

    render_unified_inbox(
        &env_name,
        &scope,
        cursor.acked_through_seq,
        total_matching,
        unread_count,
        entries,
        args.unread,
        args.output,
    )
}

fn collect_host_session_ack_targets(
    target: &EnvironmentSessionTarget,
    session_filter: Option<&str>,
) -> anyhow::Result<(Vec<String>, Option<String>)> {
    let EnvironmentSessionTarget::Host { environment, .. } = target else {
        return Ok((Vec::new(), None));
    };
    let records = load_all_host_session_records(environment, session_filter)?;
    let mut ids = Vec::with_capacity(records.len());
    let mut max_ts: Option<String> = None;
    for record in records {
        if max_ts
            .as_deref()
            .is_none_or(|cur| record.created_at.as_str() > cur)
        {
            max_ts = Some(record.created_at);
        }
        ids.push(record.id);
    }
    Ok((ids, max_ts))
}

fn load_all_host_session_records(
    environment: &HostEnvironment,
    session_filter: Option<&str>,
) -> anyhow::Result<Vec<MessageRecord>> {
    let root = agents_root(environment);
    let dir_entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    existing_private_dir(&root)?;
    let mut out = Vec::new();
    for entry in dir_entries {
        let Ok(entry) = entry else {
            continue;
        };
        let dir = entry.path();
        if !dir.join("messages").is_dir() {
            continue;
        }
        if let Ok(records) = list_messages(&dir) {
            for record in records {
                if let Some(wanted) = session_filter
                    && record.target_session_id != wanted
                {
                    continue;
                }
                out.push(record);
            }
        }
    }
    out.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(out)
}

fn collect_unified_inbox(
    target: &EnvironmentSessionTarget,
    mailbox: &EnvironmentMailbox,
    scope: &str,
    filter: &MailboxFilter,
    include_sessions: bool,
) -> anyhow::Result<(Vec<UnifiedInboxEntry>, InboxCursor)> {
    let cursor = mailbox.read_cursor(scope)?;
    let mut combined: Vec<UnifiedInboxEntry> = mailbox
        .query_entries(scope, filter)?
        .into_iter()
        .map(|(entry, acked)| UnifiedInboxEntry::from_mailbox(entry, acked))
        .collect();

    if include_sessions
        && filter.status.is_none()
        && let EnvironmentSessionTarget::Host { environment, .. } = target
    {
        let session_filter = filter.session.as_deref();
        for record in load_all_host_session_records(environment, session_filter)? {
            let acked = is_session_message_acked(&cursor, &record.id, &record.created_at);
            if filter.unread_only && acked {
                continue;
            }
            let unified = UnifiedInboxEntry::from_message_record(record, acked);
            if let Some(from) = filter.from_peer.as_deref()
                && !unified.from_peer.eq_ignore_ascii_case(from)
            {
                continue;
            }
            combined.push(unified);
        }
    }

    combined.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.seq.cmp(&b.seq))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok((combined, cursor))
}

fn render_ack_outcome(
    env_name: &str,
    outcome: &AckOutcome,
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "environment": env_name,
                    "scope": outcome.scope,
                    "acked_count": outcome.acked_count,
                    "acked_through_seq": outcome.acked_through_seq,
                    "acked_ids": outcome.acked_ids,
                }))?
            );
        }
        OutputFormat::Text => {
            let style = Capabilities::from_process(OutputMode::Text).stdout_style();
            println!(
                "{} Acknowledged {} inbox item(s) in {} (cursor seq #{})",
                style.status(Status::Done),
                outcome.acked_count,
                terminal_text(env_name),
                outcome.acked_through_seq
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_unified_inbox(
    env_name: &str,
    scope: &str,
    acked_through_seq: u64,
    total_matching: usize,
    unread_count: usize,
    entries: &[UnifiedInboxEntry],
    unread_only: bool,
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "environment": env_name,
                    "scope": scope,
                    "acked_through_seq": acked_through_seq,
                    "unread_count": unread_count,
                    "entries_total": total_matching,
                    "entries": entries,
                }))?
            );
        }
        OutputFormat::Text => {
            print!(
                "{}",
                format_unified_inbox_text(env_name, entries, total_matching, unread_only)
            );
        }
    }
    Ok(())
}

pub(crate) fn format_unified_inbox_text(
    env_name: &str,
    entries: &[UnifiedInboxEntry],
    total_matching: usize,
    unread_only: bool,
) -> String {
    let style = Capabilities::from_process(OutputMode::Text).stdout_style();
    let mut out = String::new();
    if entries.is_empty() {
        let label = if unread_only {
            "No unread inbox entries"
        } else {
            "Inbox is empty"
        };
        out.push_str(&format!(
            "{label} in {}.\n{} cw report {} --status progress \"status update\"\n",
            terminal_text(env_name),
            style.status(Status::Next),
            terminal_text(env_name),
        ));
        return out;
    }
    if total_matching > entries.len() {
        out.push_str(&format!(
            "({} older entries omitted)\n",
            total_matching - entries.len()
        ));
    }
    for entry in entries {
        let badge = entry
            .status
            .map(|s| s.as_str())
            .unwrap_or(entry.state.as_str());
        let seq_tag = entry.seq.map(|n| format!("#{n} ")).unwrap_or_default();
        let ack_tag = if entry.acked { "acked" } else { "unread" };
        let summary_src = entry
            .error_reason
            .as_deref()
            .or(entry.reply_text.as_deref())
            .unwrap_or(entry.text.as_str());
        let first_line = summary_src.lines().next().unwrap_or_default();
        let (summary, truncated) = truncate_utf8(first_line, 80);
        let meta = if entry.metadata.is_empty() {
            String::new()
        } else {
            let pairs: Vec<String> = entry
                .metadata
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            format!(" [{}]", terminal_text(&pairs.join(" ")))
        };
        out.push_str(&format!(
            "{seq_tag}{}\t{}\t{}\t{}\t{}{}{}\n",
            terminal_text(&entry.id),
            badge,
            ack_tag,
            terminal_text(&entry.from_peer),
            terminal_text(&summary),
            if truncated { "…" } else { "" },
            meta,
        ));
    }
    if entries.iter().any(|e| !e.acked) {
        out.push_str(&format!(
            "{} cw inbox {} --ack-all\n",
            style.status(Status::Next),
            terminal_text(env_name),
        ));
    }
    out
}

/// Level-triggered wait helper factored for deterministic testing without
/// mutating `inbox-cursor.json`.
async fn wait_for_inbox_unread(
    target: &EnvironmentSessionTarget,
    mailbox: &EnvironmentMailbox,
    env_name: &str,
    filter: &MailboxFilter,
    include_sessions: bool,
    timeout: Duration,
    poll_interval: Duration,
) -> anyhow::Result<(Vec<UnifiedInboxEntry>, InboxCursor)> {
    let deadline = Instant::now() + timeout;
    loop {
        let (entries, cursor) =
            collect_unified_inbox(target, mailbox, SCOPE_ALL, filter, include_sessions)?;
        if !entries.is_empty() {
            return Ok((entries, cursor));
        }
        let now = Instant::now();
        if now >= deadline {
            anyhow::bail!(
                "timed out waiting for unread inbox entries in {env_name}; no new reports arrived"
            );
        }
        let sleep_for = poll_interval.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_for).await;
    }
}

/// Level-triggered `cw wait --inbox`: returns immediately if unread entries
/// already exist, otherwise waits until arrival or timeout. Never mutates the
/// ack cursor.
pub(crate) async fn handle_wait_inbox(
    globals: &Globals,
    args: &WaitArgs,
    timeout: Duration,
) -> anyhow::Result<()> {
    let env_ref = flat::select_environment(
        "wait",
        args.environment.clone(),
        args.in_environment.clone(),
        &args.retired_session,
    )?;
    let target = resolve_environment_session_target(globals, env_ref.as_deref()).await?;
    let env_name = dispatch::environment_name(&target);
    let mailbox = mailbox_for_target(&target)?;
    let filter = MailboxFilter {
        unread_only: true,
        status: args.status,
        from_peer: args.from.clone(),
        session: None,
    };

    let (entries, cursor) = wait_for_inbox_unread(
        &target,
        &mailbox,
        &env_name,
        &filter,
        args.all,
        timeout,
        INBOX_WAIT_POLL_INTERVAL,
    )
    .await?;

    let latest_seq = entries.iter().filter_map(|e| e.seq).max().unwrap_or(0);
    match args.output {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "event": "inbox_unread",
                    "environment": env_name,
                    "scope": SCOPE_ALL,
                    "acked_through_seq": cursor.acked_through_seq,
                    "unread_count": entries.len(),
                    "latest_seq": latest_seq,
                    "entries": entries,
                }))?
            );
        }
        OutputFormat::Text => {
            let style = Capabilities::from_process(OutputMode::Text).stdout_style();
            println!(
                "{} {} unread inbox item(s) in {}",
                style.status(Status::Done),
                entries.len(),
                terminal_text(&env_name),
            );
            print!(
                "{}",
                format_unified_inbox_text(&env_name, &entries, entries.len(), true)
            );
        }
    }
    Ok(())
}

/// Validates and deduplicates `--message ID...` for `cw wait --any`.
pub(crate) fn validate_wait_any_message_ids(raw_ids: &[String]) -> anyhow::Result<Vec<String>> {
    anyhow::ensure!(
        !raw_ids.is_empty(),
        "--any requires at least one `--message ID`"
    );
    let mut seen = HashSet::new();
    let mut ids = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let id = canonical_uuid(raw).map_err(|_| not_a_managed_message(raw))?;
        if seen.insert(id.clone()) {
            ids.push(id);
        }
    }
    anyhow::ensure!(
        ids.len() <= MAX_WAIT_ANY_MESSAGES,
        "cannot wait on more than {MAX_WAIT_ANY_MESSAGES} message IDs at once (got {})",
        ids.len()
    );
    Ok(ids)
}

struct SettledManagedMessage {
    message_id: String,
    record: MessageRecord,
    end: WaitEnd,
}

async fn wait_one_managed_message(
    globals: Globals,
    message_id: String,
    expected_environment: Option<String>,
    timeout: Duration,
) -> anyhow::Result<SettledManagedMessage> {
    if let Some(record) = platform_host::wait_record_only(
        &globals,
        &message_id,
        expected_environment.as_deref(),
        timeout,
    )
    .await?
    {
        return Ok(SettledManagedMessage {
            message_id,
            record,
            end: WaitEnd::Terminal,
        });
    }
    if let Some((record, end)) = native_host::wait_record_only(
        &globals,
        &message_id,
        expected_environment.as_deref(),
        timeout,
    )
    .await?
    {
        return Ok(SettledManagedMessage {
            message_id,
            record,
            end,
        });
    }
    if globals.placement == Some(EnvironmentPlacement::Platform) {
        return Err(not_a_managed_message(&message_id));
    }
    let Some((environment, dir)) = find_message(&message_id)? else {
        return Err(not_a_managed_message(&message_id));
    };
    if let Some(expected) = expected_environment.as_deref()
        && environment.name != expected
        && environment.id != expected
    {
        anyhow::bail!(
            "managed message {message_id} belongs to environment {}, not {expected}",
            environment.name
        );
    }
    let (record, end) = wait_for_message(&environment, &dir, &message_id, timeout).await?;
    Ok(SettledManagedMessage {
        message_id,
        record,
        end,
    })
}

/// Waits concurrently on up to 32 managed message IDs across Cloud, Local VM,
/// and Trusted Host placements and returns as soon as the first message settles
/// into a terminal state.
pub(crate) async fn handle_wait_any_messages(
    globals: &Globals,
    raw_ids: &[String],
    expected_environment: Option<&str>,
    timeout: Duration,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let ids = validate_wait_any_message_ids(raw_ids)?;
    let expected = expected_environment.map(str::to_owned);
    let futures: Vec<_> = ids
        .iter()
        .map(|message_id| {
            Box::pin(wait_one_managed_message(
                globals.clone(),
                message_id.clone(),
                expected.clone(),
                timeout,
            ))
        })
        .collect();

    let (settled, _index, _remaining) = select_all(futures).await;
    let settled = settled?;
    let pending: Vec<String> = ids
        .into_iter()
        .filter(|id| id != &settled.message_id)
        .collect();

    match output {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "event": "message_settled",
                    "matched_message_id": settled.message_id,
                    "pending_message_ids": pending,
                    "message": settled.record,
                }))?
            );
        }
        OutputFormat::Text => {
            print_message_result(&settled.record, OutputFormat::Text)?;
            if !pending.is_empty() {
                eprintln!(
                    "({} other message(s) still pending: {})",
                    pending.len(),
                    pending.join(", ")
                );
            }
        }
    }

    match wait_failure(&settled.record, &settled.end).or_else(|| message_failure(&settled.record)) {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}
