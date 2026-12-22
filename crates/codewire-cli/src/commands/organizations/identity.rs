//! `cw identity`: sandbox identity (docs/dev/SANDBOX-IDENTITY.md). An
//! organization's owners and admins set each Sandbox's identity groups,
//! register the audiences its Sandboxes may get tokens for, and stop or
//! resume minting.

use codewire_client::ClientError;
use codewire_client::sandbox_identity::{
    EnvironmentIdentityGroupGrant, EnvironmentIdentityGroups, GetEnvironmentIdentityGroupsRequest,
    GrantEnvironmentIdentityGroupRequest, IdentityAudience, IdentityAudienceGroups,
    IdentityAuditLogEntry, IdentityGroupUser, IdentityGroupUserReason,
    ListIdentityAudiencesRequest, ListIdentityAuditLogsRequest, RegisterIdentityAudienceRequest,
    RemoveIdentityAudienceRequest, ResumeIdentityMintingRequest,
    RevokeEnvironmentIdentityGroupRequest, SetEnvironmentIdentityGroupsRequest,
    StopIdentityMintingRequest,
};
use serde_json::json;

use super::*;
use crate::commands::progress::terminal_text;
use crate::output::{Capabilities, OutputMode, Status, Style, render_next};

pub(crate) const IDENTITY_LONG_ABOUT: &str = "Sandbox identity: short-lived tokens a cloud Sandbox gets to prove which organization's Sandbox it is, for one verifier the organization registered.\n\nAn organization's owners and admins set each Sandbox's identity groups, grant time-bounded groups with --ttl, register audiences, inspect the identity audit log, and stop or resume minting. Inside a cloud Sandbox, `cw identity token --resource URI` prints a token.\n\n  cw identity groups app\n  cw identity groups set app data-readers\n  cw identity grant app --group k8s-dev-admin --ttl 2h\n  cw identity revoke app --group k8s-dev-admin\n  cw identity audit\n  cw identity audience add https://k8s.example.com --lifetime 5m\n  cw identity audience list\n  cw identity stop app\n  cw identity resume app\n  cw identity token --resource https://k8s.example.com";

#[derive(Debug, Args)]
pub(crate) struct IdentityArgs {
    #[command(subcommand)]
    pub(crate) command: IdentityCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum IdentityCommand {
    #[command(about = "Show a Sandbox's identity groups; `set` replaces them")]
    Groups(IdentityGroupsArgs),
    #[command(
        about = "Grant an identity group to a Sandbox, optionally time-bounded with --ttl",
        after_help = "Examples:\n  cw identity grant app --group k8s-dev-admin --ttl 2h\n  cw identity grant app --group data-readers\n\nEveryone who can run code in the Sandbox can use its groups. Time-bounded grants (--ttl, 1m to 24h) expire automatically and clamp minted token lifetimes so tokens never outlive the grant."
    )]
    Grant(IdentityGrantArgs),
    #[command(about = "Revoke an identity group from a Sandbox before expiry")]
    Revoke(IdentityRevokeArgs),
    #[command(about = "Show the organization's sandbox identity audit log")]
    Audit(IdentityAuditArgs),
    #[command(
        subcommand,
        about = "Register, list and remove the verifiers tokens are for"
    )]
    Audience(IdentityAudienceCommand),
    #[command(about = "Stop minting tokens for a Sandbox, or the whole organization")]
    Stop(IdentityMintingArgs),
    #[command(about = "Resume minting tokens for a Sandbox, or the whole organization")]
    Resume(IdentityMintingArgs),
    #[command(
        about = "Print this Sandbox's token for one audience; inside a cloud Sandbox only",
        long_about = "Print this Sandbox's identity token for one audience its organization registered, on standard output with no newline. Inside a cloud Sandbox only; it needs no sign-in or organization.\n\n  kubectl --token \"$(cw identity token --resource https://k8s.example.com)\" get pods"
    )]
    Token(crate::identity_token::IdentityTokenArgs),
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub(crate) struct IdentityGroupsArgs {
    #[command(subcommand)]
    pub(crate) command: Option<IdentityGroupsCommand>,
    #[arg(
        value_name = "ENV",
        required = true,
        help = "The Sandbox, by name or ID"
    )]
    pub(crate) environment: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Subcommand)]
pub(crate) enum IdentityGroupsCommand {
    #[command(
        about = "Replace a Sandbox's identity groups; --clear removes them all",
        after_help = "Everyone who can run code in the Sandbox can use its groups: its creator, members granted operator or owner, the organization's owners and admins, and every process in it. The command lists them.\n\nA group name is 1 to 63 lowercase letters, digits and hyphens; `all` is reserved. A Sandbox has at most 32."
    )]
    Set(IdentityGroupsSetArgs),
}

#[derive(Debug, Args)]
#[command(group = clap::ArgGroup::new("new_groups").required(true).args(["groups", "clear"]))]
pub(crate) struct IdentityGroupsSetArgs {
    #[arg(value_name = "ENV", help = "The Sandbox, by name or ID")]
    pub(crate) environment: String,
    #[arg(
        value_name = "GROUP",
        help = "The Sandbox's groups, replacing those it has"
    )]
    pub(crate) groups: Vec<String>,
    #[arg(long, conflicts_with = "groups", help = "Remove every group")]
    pub(crate) clear: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct IdentityGrantArgs {
    #[arg(value_name = "ENV", help = "The Sandbox, by name or ID")]
    pub(crate) environment: String,
    #[arg(long, value_name = "GROUP", help = "The identity group to grant")]
    pub(crate) group: String,
    #[arg(
        long,
        value_name = "DURATION",
        value_parser = parse_grant_ttl,
        help = "How long the grant lasts, 1m to 24h (e.g. 30m, 2h, 1h30m); omit for permanent"
    )]
    pub(crate) ttl: Option<u32>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct IdentityRevokeArgs {
    #[arg(value_name = "ENV", help = "The Sandbox, by name or ID")]
    pub(crate) environment: String,
    #[arg(long, value_name = "GROUP", help = "The identity group to revoke")]
    pub(crate) group: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct IdentityAuditArgs {
    #[arg(
        long = "env",
        value_name = "ENV",
        help = "Filter to one Sandbox, by name or ID"
    )]
    pub(crate) environment: Option<String>,
    #[arg(
        long,
        value_name = "ACTION",
        help = "Filter to one audit action (e.g. identity.groups.changed)"
    )]
    pub(crate) action: Option<String>,
    #[arg(
        long,
        value_name = "N",
        default_value_t = 50,
        help = "Maximum entries to show (1 to 200)"
    )]
    pub(crate) limit: i32,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Subcommand)]
pub(crate) enum IdentityAudienceCommand {
    #[command(
        about = "Register a verifier: an https URI tokens may name as their audience",
        after_help = "Examples:\n  cw identity audience add https://k8s.example.com\n  cw identity audience add https://vault.example.com:8200/v1/auth/jwt --groups readers --lifetime 5m --file vault\n\nThe audience is stored in its canonical form: lowercase scheme and host, no :443, and the path exactly as written. It can't be an IP address, a local or private-network name, the in-cluster Kubernetes API, or a domain this deployment serves."
    )]
    Add(IdentityAudienceAddArgs),
    #[command(
        visible_alias = "ls",
        about = "List the organization's registered audiences"
    )]
    List(IdentityAudienceListArgs),
    #[command(visible_alias = "rm", about = "Remove a registered audience")]
    Remove(IdentityAudienceRemoveArgs),
}

/// A claim a registration may add to its tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum IdentityClaim {
    #[value(name = "created_by")]
    CreatedBy,
    #[value(name = "environment_name")]
    EnvironmentName,
}

#[derive(Debug, Args)]
pub(crate) struct IdentityAudienceAddArgs {
    #[arg(value_name = "URI", help = "The verifier's audience, an https URI")]
    pub(crate) audience: String,
    #[arg(
        long,
        value_name = "GROUP",
        value_delimiter = ',',
        help = "Only these of a Sandbox's groups go in its tokens (default: every group)"
    )]
    pub(crate) groups: Option<Vec<String>>,
    #[arg(
        long,
        value_name = "DURATION",
        value_parser = parse_lifetime,
        help = "How long a token lives, 1m to 10m (default 10m)"
    )]
    pub(crate) lifetime: Option<u32>,
    #[arg(
        long,
        value_enum,
        help = "Add this claim to its tokens; repeat for both"
    )]
    pub(crate) claim: Vec<IdentityClaim>,
    #[arg(
        long,
        value_name = "NAME",
        help = "Keep a current token in /codewire/run/identity/NAME.jwt in each Sandbox"
    )]
    pub(crate) file: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct IdentityAudienceListArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct IdentityAudienceRemoveArgs {
    #[arg(
        value_name = "URI",
        help = "The registered audience, in any spelling of it"
    )]
    pub(crate) audience: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
#[command(group = clap::ArgGroup::new("target").required(true).args(["environment", "org"]))]
pub(crate) struct IdentityMintingArgs {
    #[arg(value_name = "ENV", help = "The Sandbox, by name or ID")]
    pub(crate) environment: Option<String>,
    #[arg(long, help = "Every Sandbox in the current organization")]
    pub(crate) org: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

/// `--lifetime`: whole minutes or seconds, such as `10m` or `90s`. The
/// server holds it to 1 to 10 minutes.
fn parse_lifetime(raw: &str) -> Result<u32, String> {
    let invalid =
        || format!("{raw:?} is not a lifetime: use minutes or seconds, such as 10m or 90s");
    let (number, multiplier) = match (raw.strip_suffix('m'), raw.strip_suffix('s')) {
        (Some(minutes), _) => (minutes, 60),
        (_, Some(seconds)) => (seconds, 1),
        _ => return Err(invalid()),
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    number
        .parse::<u32>()
        .ok()
        .and_then(|number| number.checked_mul(multiplier))
        .ok_or_else(invalid)
}

/// `--ttl`: whole hours, minutes, and/or seconds between 1m and 24h, such as
/// `90s`, `30m`, `2h`, or `1h30m`.
fn parse_grant_ttl(raw: &str) -> Result<u32, String> {
    const MIN_SECONDS: u32 = 60;
    const MAX_SECONDS: u32 = 24 * 60 * 60;
    let invalid = || {
        format!(
            "{raw:?} is not a valid TTL: use 1m to 24h with h, m, or s units (such as 30m, 2h, or 1h30m)"
        )
    };
    if raw.is_empty() || !raw.is_ascii() {
        return Err(invalid());
    }
    let mut rest = raw;
    let mut total: u32 = 0;
    let mut last_rank: u8 = 0;
    while !rest.is_empty() {
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 || digits_len == rest.len() {
            return Err(invalid());
        }
        let amount = rest[..digits_len].parse::<u32>().map_err(|_| invalid())?;
        let unit = rest.as_bytes()[digits_len];
        let (rank, multiplier) = match unit {
            b'h' => (1_u8, 3_600_u32),
            b'm' => (2_u8, 60_u32),
            b's' => (3_u8, 1_u32),
            _ => return Err(invalid()),
        };
        if rank <= last_rank {
            return Err(invalid());
        }
        last_rank = rank;
        let part = amount.checked_mul(multiplier).ok_or_else(invalid)?;
        total = total.checked_add(part).ok_or_else(invalid)?;
        rest = &rest[digits_len + 1..];
    }
    if !(MIN_SECONDS..=MAX_SECONDS).contains(&total) {
        return Err("TTL must be between 1 minute and 24 hours".to_owned());
    }
    Ok(total)
}

pub(crate) async fn handle_identity_command(
    globals: &Globals,
    args: IdentityArgs,
) -> anyhow::Result<()> {
    match args.command {
        IdentityCommand::Groups(args) => match args.command {
            Some(IdentityGroupsCommand::Set(set)) => set_groups(globals, set).await,
            None => {
                let environment = args.environment.context("name the Sandbox: ENV")?;
                show_groups(globals, &environment, args.output).await
            }
        },
        IdentityCommand::Grant(args) => grant_group(globals, args).await,
        IdentityCommand::Revoke(args) => revoke_group(globals, args).await,
        IdentityCommand::Audit(args) => list_audit(globals, args).await,
        IdentityCommand::Audience(command) => audience(globals, command).await,
        IdentityCommand::Stop(args) => minting(globals, args, Switch::Stop).await,
        IdentityCommand::Resume(args) => minting(globals, args, Switch::Resume).await,
        IdentityCommand::Token(args) => crate::identity_token::identity_token(args).await,
    }
}

/// A failed call, in the user's terms: the server's own refusal names the
/// rule a request broke.
fn failed(action: &str, error: ClientError) -> anyhow::Error {
    anyhow::anyhow!("couldn't {action}: {}", error.message())
}

fn print_json(value: &serde_json::Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn stdout_style() -> Style {
    Capabilities::from_process(OutputMode::Text).stdout_style()
}

/// The org and the Sandbox `environment` names in it.
async fn sandbox(globals: &Globals, environment: &str) -> anyhow::Result<(String, String)> {
    let (org_id, _, environments) = resolve_platform_context(globals).await?;
    let environment_id = resolve_environment_id(&environments, &org_id, environment).await?;
    Ok((org_id, environment_id))
}

async fn show_groups(
    globals: &Globals,
    environment: &str,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let (org_id, environment_id) = sandbox(globals, environment).await?;
    let client = super::super::guided_credentials::platform_client(globals)?;
    let groups = client
        .get_environment_identity_groups(GetEnvironmentIdentityGroupsRequest {
            org_id,
            environment_id,
            ..Default::default()
        })
        .await
        .map_err(|error| failed("read the identity groups", error))?
        .groups
        .into_option()
        .unwrap_or_default();
    match output {
        OutputFormat::Json => print_json(&groups_json(&groups)),
        OutputFormat::Text => {
            print!(
                "{}",
                groups_text_with_grants(
                    environment,
                    &groups.groups,
                    &groups.grants,
                    time::OffsetDateTime::now_utc().unix_timestamp(),
                    stdout_style()
                )
            );
            Ok(())
        }
    }
}

fn timestamp_rfc3339(ts: &codewire_client::Timestamp) -> Option<String> {
    crate::time_util::from_unix_timestamp_checked(
        ts.seconds,
        u32::try_from(ts.nanos).unwrap_or_default(),
    )
    .map(crate::time_util::format_rfc3339_auto_si)
}

fn grant_json(grant: &EnvironmentIdentityGroupGrant) -> serde_json::Value {
    json!({
        "group": grant.group,
        "expires_at": grant.expires_at.as_option().and_then(timestamp_rfc3339),
        "granted_by": grant.granted_by,
        "granted_at": grant.granted_at.as_option().and_then(timestamp_rfc3339),
    })
}

fn groups_json(groups: &EnvironmentIdentityGroups) -> serde_json::Value {
    let mut value = json!({
        "environment_id": groups.environment_id,
        "groups": groups.groups,
        "version": groups.version,
    });
    if !groups.grants.is_empty() {
        value["grants"] = groups.grants.iter().map(grant_json).collect();
    }
    value
}

fn format_remaining(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let hours = seconds / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let rem = seconds % 60;
    match (hours, minutes, rem) {
        (0, 0, s) => format!("{s}s"),
        (0, m, 0) => format!("{m}m"),
        (0, m, s) => format!("{m}m {s}s"),
        (h, 0, _) => format!("{h}h"),
        (h, m, _) => format!("{h}h {m}m"),
    }
}

fn format_local_or_utc(ts_seconds: i64) -> String {
    const FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    time::OffsetDateTime::from_unix_timestamp(ts_seconds)
        .ok()
        .and_then(|dt| dt.format(FMT).ok())
        .unwrap_or_else(|| "unknown time".to_owned())
}

/// One group a line, or the empty state and the command that fills it.
#[cfg(test)]
fn groups_text(environment: &str, groups: &[String], style: Style) -> String {
    groups_text_with_grants(environment, groups, &[], 0, style)
}

fn groups_text_with_grants(
    environment: &str,
    groups: &[String],
    grants: &[EnvironmentIdentityGroupGrant],
    now_seconds: i64,
    style: Style,
) -> String {
    let environment = terminal_text(environment);
    if groups.is_empty() && grants.is_empty() {
        return format!(
            "{environment} has no identity groups.\n{}",
            render_next(
                &format!("cw identity groups set {environment} GROUP…"),
                style
            )
        );
    }
    let has_expiring = grants.iter().any(|grant| grant.expires_at.is_set());
    if !has_expiring {
        return groups.iter().map(|group| format!("{group}\n")).collect();
    }
    let width = grants
        .iter()
        .map(|grant| grant.group.chars().count())
        .max()
        .unwrap_or_default();
    grants
        .iter()
        .map(|grant| match grant.expires_at.as_option() {
            Some(expires_at) => {
                let remaining = format_remaining(expires_at.seconds.saturating_sub(now_seconds));
                format!(
                    "{:<width$}  expires in {remaining} ({})\n",
                    terminal_text(&grant.group),
                    format_local_or_utc(expires_at.seconds),
                )
            }
            None => format!("{:<width$}  permanent\n", terminal_text(&grant.group)),
        })
        .collect()
}

async fn grant_group(globals: &Globals, args: IdentityGrantArgs) -> anyhow::Result<()> {
    let (org_id, environment_id) = sandbox(globals, &args.environment).await?;
    let client = super::super::guided_credentials::platform_client(globals)?;
    let response = client
        .grant_environment_identity_group(GrantEnvironmentIdentityGroupRequest {
            org_id,
            environment_id,
            group: args.group.clone(),
            ttl: args
                .ttl
                .map(|seconds| codewire_client::ProtoDuration::from_secs(i64::from(seconds)))
                .into(),
            ..Default::default()
        })
        .await
        .map_err(|error| failed("grant the identity group", error))?;
    let stored = response.groups.into_option().unwrap_or_default();
    let grant = response.grant.into_option().unwrap_or_default();
    match args.output {
        OutputFormat::Json => {
            let mut value = groups_json(&stored);
            value["grant"] = grant_json(&grant);
            value["changed"] = json!(response.changed);
            value["can_run_code"] = response
                .can_run_code
                .iter()
                .map(|user| {
                    json!({
                        "user_id": user.user_id,
                        "email": user.email,
                        "reason": reason_name(user),
                    })
                })
                .collect();
            print_json(&value)
        }
        OutputFormat::Text => {
            print!(
                "{}",
                grant_group_text(
                    &args.environment,
                    &grant,
                    args.ttl,
                    response.changed,
                    &response.can_run_code,
                    stdout_style(),
                )
            );
            Ok(())
        }
    }
}

fn grant_group_text(
    environment: &str,
    grant: &EnvironmentIdentityGroupGrant,
    ttl_seconds: Option<u32>,
    changed: bool,
    can_run_code: &[IdentityGroupUser],
    style: Style,
) -> String {
    let environment = terminal_text(environment);
    let group = terminal_text(&grant.group);
    let done = style.status(Status::Done);
    let mut text = match (grant.expires_at.as_option(), changed) {
        (Some(expires_at), _) => {
            let duration = ttl_seconds
                .map(|seconds| format_remaining(i64::from(seconds)))
                .unwrap_or_else(|| "the requested TTL".to_owned());
            format!(
                "{done} Granted {group} to {environment} for {duration} (expires {}).\n",
                format_local_or_utc(expires_at.seconds),
            )
        }
        (None, true) => format!("{done} Granted {group} to {environment} (permanent).\n"),
        (None, false) => format!("{environment} already has permanent identity group {group}.\n"),
    };
    text.push_str(&format!(
        "\nWho can run code in {environment}, and so use this group:\n"
    ));
    for user in can_run_code {
        text.push_str(&format!(
            "  {}{}{}\n",
            terminal_text(&user.email),
            style.separator(),
            reason_text(user)
        ));
    }
    text.push_str(&format!("  and every process running in {environment}.\n"));
    if grant.expires_at.is_set() {
        text.push_str(
            "\nMinted tokens carrying this group expire no later than the grant. Revoke early with `cw identity revoke`.\n",
        );
    } else if changed {
        text.push_str(
            "\nThe Sandbox gets the change within 5 minutes, when it renews its token.\n",
        );
    }
    text
}

async fn revoke_group(globals: &Globals, args: IdentityRevokeArgs) -> anyhow::Result<()> {
    let (org_id, environment_id) = sandbox(globals, &args.environment).await?;
    let client = super::super::guided_credentials::platform_client(globals)?;
    let response = client
        .revoke_environment_identity_group(RevokeEnvironmentIdentityGroupRequest {
            org_id,
            environment_id,
            group: args.group.clone(),
            ..Default::default()
        })
        .await
        .map_err(|error| failed("revoke the identity group", error))?;
    let stored = response.groups.into_option().unwrap_or_default();
    match args.output {
        OutputFormat::Json => {
            let mut value = groups_json(&stored);
            value["group"] = json!(args.group);
            value["changed"] = json!(response.changed);
            print_json(&value)
        }
        OutputFormat::Text => {
            print!(
                "{}",
                revoke_group_text(
                    &args.environment,
                    &args.group,
                    response.changed,
                    stdout_style()
                )
            );
            Ok(())
        }
    }
}

fn revoke_group_text(environment: &str, group: &str, changed: bool, style: Style) -> String {
    let environment = terminal_text(environment);
    let group = terminal_text(group);
    if !changed {
        return format!("{environment} does not have identity group {group}.\n");
    }
    format!(
        "{} Revoked {group} from {environment}.\nThe Sandbox stops receiving this group on its next token renewal (within 5 minutes). Tokens already issued keep their groups until they expire.\n",
        style.status(Status::Done),
    )
}

async fn list_audit(globals: &Globals, args: IdentityAuditArgs) -> anyhow::Result<()> {
    let (org_id, environment_id) = match &args.environment {
        Some(environment) => sandbox(globals, environment).await?,
        None => (resolve_platform_context(globals).await?.0, String::new()),
    };
    let client = super::super::guided_credentials::platform_client(globals)?;
    let entries = client
        .list_identity_audit_logs(ListIdentityAuditLogsRequest {
            org_id,
            environment_id,
            action: args.action.unwrap_or_default(),
            limit: args.limit,
            offset: 0,
            ..Default::default()
        })
        .await
        .map_err(|error| failed("read the identity audit log", error))?
        .entries;
    match args.output {
        OutputFormat::Json => print_json(&entries.iter().map(audit_entry_json).collect()),
        OutputFormat::Text => {
            print!("{}", audit_entries_text(&entries, stdout_style()));
            Ok(())
        }
    }
}

fn audit_entry_json(entry: &IdentityAuditLogEntry) -> serde_json::Value {
    let metadata = if entry.metadata_json.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(&entry.metadata_json).unwrap_or(serde_json::Value::Null)
    };
    json!({
        "id": entry.id,
        "timestamp": entry.timestamp.as_option().and_then(timestamp_rfc3339),
        "action": entry.action,
        "actor_user_id": entry.actor_user_id,
        "actor_email": entry.actor_email,
        "environment_id": entry.environment_id,
        "group": entry.group,
        "operation": entry.operation,
        "expires_at": entry.expires_at.as_option().and_then(timestamp_rfc3339),
        "metadata": metadata,
    })
}

fn short_id(id: &str) -> String {
    if id.is_empty() {
        "-".to_owned()
    } else {
        id.chars().take(12).collect()
    }
}

fn audit_entries_text(entries: &[IdentityAuditLogEntry], style: Style) -> String {
    if entries.is_empty() {
        return format!(
            "No identity audit events recorded yet.\n{}",
            render_next("cw identity grant ENV --group GROUP --ttl 1h", style)
        );
    }
    let rows: Vec<[String; 6]> = entries
        .iter()
        .map(|entry| {
            let when = entry
                .timestamp
                .as_option()
                .map_or_else(|| "-".to_owned(), |ts| format_local_or_utc(ts.seconds));
            let actor = if entry.actor_email.is_empty() {
                "-".to_owned()
            } else {
                terminal_text(&entry.actor_email)
            };
            let group = if entry.group.is_empty() {
                "-".to_owned()
            } else if entry.operation.is_empty() {
                terminal_text(&entry.group)
            } else {
                format!(
                    "{} ({})",
                    terminal_text(&entry.group),
                    terminal_text(&entry.operation)
                )
            };
            let expiry = entry
                .expires_at
                .as_option()
                .map_or_else(|| "-".to_owned(), |ts| format_local_or_utc(ts.seconds));
            [
                when,
                terminal_text(&entry.action),
                actor,
                short_id(&entry.environment_id),
                group,
                expiry,
            ]
        })
        .collect();
    let headings = ["TIME", "ACTION", "ACTOR", "SANDBOX", "GROUP", "EXPIRES"];
    let widths: Vec<usize> = (0..5)
        .map(|column| {
            rows.iter()
                .map(|row| row[column].chars().count())
                .chain([headings[column].len()])
                .max()
                .unwrap_or_default()
        })
        .collect();
    std::iter::once(headings.map(str::to_owned))
        .chain(rows)
        .map(|row| {
            format!(
                "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}\n",
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                row[5],
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
                w3 = widths[3],
                w4 = widths[4],
            )
        })
        .collect()
}

async fn set_groups(globals: &Globals, args: IdentityGroupsSetArgs) -> anyhow::Result<()> {
    let (org_id, environment_id) = sandbox(globals, &args.environment).await?;
    let client = super::super::guided_credentials::platform_client(globals)?;
    let groups = if args.clear { Vec::new() } else { args.groups };
    let response = client
        .set_environment_identity_groups(SetEnvironmentIdentityGroupsRequest {
            org_id,
            environment_id,
            groups,
            ..Default::default()
        })
        .await
        .map_err(|error| failed("set the identity groups", error))?;
    let stored = response.groups.into_option().unwrap_or_default();
    match args.output {
        OutputFormat::Json => {
            let mut value = groups_json(&stored);
            value["previous_groups"] = json!(response.previous_groups);
            value["changed"] = json!(response.changed);
            value["can_run_code"] = response
                .can_run_code
                .iter()
                .map(|user| {
                    json!({
                        "user_id": user.user_id,
                        "email": user.email,
                        "reason": reason_name(user),
                    })
                })
                .collect();
            print_json(&value)
        }
        OutputFormat::Text => {
            print!(
                "{}",
                set_groups_text(
                    &args.environment,
                    &stored.groups,
                    response.changed,
                    &response.can_run_code,
                    stdout_style()
                )
            );
            Ok(())
        }
    }
}

fn reason_name(user: &IdentityGroupUser) -> &'static str {
    match user.reason.as_known() {
        Some(IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_CREATOR) => "creator",
        Some(IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_OWNER_GRANT) => "owner",
        Some(IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_OPERATOR_GRANT) => "operator",
        Some(IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_ORGANIZATION_ADMIN) => {
            "organization_admin"
        }
        Some(IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_ORGANIZATION_MEMBER) => {
            "organization_member"
        }
        Some(IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_UNSPECIFIED) | None => "unknown",
    }
}

fn reason_text(user: &IdentityGroupUser) -> &'static str {
    match reason_name(user) {
        "creator" => "created it",
        "owner" => "granted owner",
        "operator" => "granted operator",
        "organization_admin" => "organization owner or admin",
        "organization_member" => "organization member",
        _ => "can run code",
    }
}

/// The outcome, then who can use the groups: everyone who can run code in
/// the Sandbox, and every process in it (docs/dev/SANDBOX-IDENTITY.md,
/// "What a group means").
fn set_groups_text(
    environment: &str,
    groups: &[String],
    changed: bool,
    can_run_code: &[IdentityGroupUser],
    style: Style,
) -> String {
    let environment = terminal_text(environment);
    let done = style.status(Status::Done);
    let mut text = match (groups.is_empty(), changed) {
        (true, true) => format!("{done} Removed every identity group from {environment}.\n"),
        (true, false) => format!("{environment} has no identity groups.\n"),
        (false, true) => format!(
            "{done} Identity groups of {environment}: {}\n",
            groups.join(", ")
        ),
        (false, false) => format!(
            "{environment} already has these identity groups: {}\n",
            groups.join(", ")
        ),
    };
    if !groups.is_empty() {
        text.push_str(&format!(
            "\nWho can run code in {environment}, and so use these groups:\n"
        ));
        for user in can_run_code {
            text.push_str(&format!(
                "  {}{}{}\n",
                terminal_text(&user.email),
                style.separator(),
                reason_text(user)
            ));
        }
        text.push_str(&format!("  and every process running in {environment}.\n"));
    }
    if changed {
        text.push_str(
            "\nThe Sandbox gets the change within 5 minutes, when it renews its token. Tokens already issued keep their groups until they expire, within 10 minutes.\n",
        );
    }
    text
}

async fn audience(globals: &Globals, command: IdentityAudienceCommand) -> anyhow::Result<()> {
    let (org_id, _, _) = resolve_platform_context(globals).await?;
    let client = super::super::guided_credentials::platform_client(globals)?;
    match command {
        IdentityAudienceCommand::Add(args) => {
            let registered = client
                .register_identity_audience(RegisterIdentityAudienceRequest {
                    org_id,
                    audience: args.audience,
                    visible_groups: args
                        .groups
                        .map(|names| IdentityAudienceGroups {
                            names,
                            ..Default::default()
                        })
                        .into(),
                    lifetime: args
                        .lifetime
                        .map(|seconds| {
                            codewire_client::ProtoDuration::from_secs(i64::from(seconds))
                        })
                        .into(),
                    claim_created_by: args.claim.contains(&IdentityClaim::CreatedBy),
                    claim_environment_name: args.claim.contains(&IdentityClaim::EnvironmentName),
                    file_name: args.file,
                    ..Default::default()
                })
                .await
                .map_err(|error| failed("register the audience", error))?
                .audience
                .into_option()
                .context("the server answered without the registration")?;
            match args.output {
                OutputFormat::Json => print_json(&audience_json(&registered)),
                OutputFormat::Text => {
                    print!("{}", registered_text(&registered, stdout_style()));
                    Ok(())
                }
            }
        }
        IdentityAudienceCommand::List(args) => {
            let audiences = client
                .list_identity_audiences(ListIdentityAudiencesRequest {
                    org_id,
                    ..Default::default()
                })
                .await
                .map_err(|error| failed("list the audiences", error))?
                .audiences;
            match args.output {
                OutputFormat::Json => print_json(&audiences.iter().map(audience_json).collect()),
                OutputFormat::Text => {
                    print!("{}", audiences_text(&audiences, stdout_style()));
                    Ok(())
                }
            }
        }
        IdentityAudienceCommand::Remove(args) => {
            let removed = client
                .remove_identity_audience(RemoveIdentityAudienceRequest {
                    org_id,
                    audience: args.audience,
                    ..Default::default()
                })
                .await
                .map_err(|error| failed("remove the audience", error))?
                .audience;
            match args.output {
                OutputFormat::Json => print_json(&json!({ "audience": removed })),
                OutputFormat::Text => {
                    println!(
                        "{} Removed {}. Sandboxes get no new token for it.",
                        stdout_style().status(Status::Done),
                        terminal_text(&removed)
                    );
                    Ok(())
                }
            }
        }
    }
}

fn lifetime_seconds(audience: &IdentityAudience) -> i64 {
    audience
        .lifetime
        .as_option()
        .map_or(600, |lifetime| lifetime.seconds)
}

fn lifetime_text(seconds: i64) -> String {
    if seconds % 60 == 0 {
        let minutes = seconds / 60;
        format!("{minutes} minute{}", if minutes == 1 { "" } else { "s" })
    } else {
        format!("{seconds} seconds")
    }
}

fn visible_groups_text(audience: &IdentityAudience) -> String {
    match audience.visible_groups.as_option() {
        None => "every group".to_owned(),
        Some(groups) if groups.names.is_empty() => "none but all".to_owned(),
        Some(groups) => groups.names.join(", "),
    }
}

fn claims(audience: &IdentityAudience) -> Vec<&'static str> {
    let mut claims = Vec::new();
    if audience.claim_created_by {
        claims.push("created_by");
    }
    if audience.claim_environment_name {
        claims.push("environment_name");
    }
    claims
}

fn audience_json(audience: &IdentityAudience) -> serde_json::Value {
    json!({
        "audience": audience.audience,
        "visible_groups": audience.visible_groups.as_option().map(|groups| groups.names.clone()),
        "lifetime_seconds": lifetime_seconds(audience),
        "claims": claims(audience),
        "file_name": audience.file_name,
        "version": audience.version,
    })
}

fn registered_text(audience: &IdentityAudience, style: Style) -> String {
    let claims = claims(audience);
    let mut text = format!(
        "{} Registered {}\n  Groups:    {}\n  Lifetime:  {}\n  Claims:    {}\n",
        style.status(Status::Done),
        terminal_text(&audience.audience),
        terminal_text(&visible_groups_text(audience)),
        lifetime_text(lifetime_seconds(audience)),
        if claims.is_empty() {
            "none".to_owned()
        } else {
            claims.join(", ")
        },
    );
    if let Some(file) = &audience.file_name {
        text.push_str(&format!(
            "  File:      /codewire/run/identity/{}.jwt\n",
            terminal_text(file)
        ));
    }
    text
}

fn audiences_text(audiences: &[IdentityAudience], style: Style) -> String {
    if audiences.is_empty() {
        return format!(
            "No audiences are registered.\n{}",
            render_next("cw identity audience add URI", style)
        );
    }
    let rows: Vec<[String; 4]> = audiences
        .iter()
        .map(|audience| {
            [
                terminal_text(&audience.audience),
                lifetime_text(lifetime_seconds(audience)),
                terminal_text(&visible_groups_text(audience)),
                audience
                    .file_name
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), terminal_text),
            ]
        })
        .collect();
    let headings = ["AUDIENCE", "LIFETIME", "GROUPS", "FILE"];
    let widths: Vec<usize> = (0..3)
        .map(|column| {
            rows.iter()
                .map(|row| row[column].chars().count())
                .chain([headings[column].len()])
                .max()
                .unwrap_or_default()
        })
        .collect();
    std::iter::once(headings.map(str::to_owned))
        .chain(rows)
        .map(|row| {
            format!(
                "{:<w0$}  {:<w1$}  {:<w2$}  {}\n",
                row[0],
                row[1],
                row[2],
                row[3],
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
            )
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Switch {
    Stop,
    Resume,
}

async fn minting(
    globals: &Globals,
    args: IdentityMintingArgs,
    switch: Switch,
) -> anyhow::Result<()> {
    let (org_id, environment_id) = match &args.environment {
        Some(environment) if !args.org => sandbox(globals, environment).await?,
        _ => (resolve_platform_context(globals).await?.0, String::new()),
    };
    let client = super::super::guided_credentials::platform_client(globals)?;
    let changed = match switch {
        Switch::Stop => {
            client
                .stop_identity_minting(StopIdentityMintingRequest {
                    org_id,
                    environment_id,
                    ..Default::default()
                })
                .await
                .map_err(|error| failed("stop minting", error))?
                .changed
        }
        Switch::Resume => {
            client
                .resume_identity_minting(ResumeIdentityMintingRequest {
                    org_id,
                    environment_id,
                    ..Default::default()
                })
                .await
                .map_err(|error| failed("resume minting", error))?
                .changed
        }
    };
    let target = match &args.environment {
        Some(environment) if !args.org => terminal_text(environment),
        _ => "every Sandbox in the organization".to_owned(),
    };
    match args.output {
        OutputFormat::Json => print_json(&json!({ "changed": changed })),
        OutputFormat::Text => {
            print!("{}", minting_text(switch, &target, changed, stdout_style()));
            Ok(())
        }
    }
}

fn minting_text(switch: Switch, target: &str, changed: bool, style: Style) -> String {
    let done = style.status(Status::Done);
    match (switch, changed) {
        (Switch::Stop, true) => format!(
            "{done} Minting stopped for {target}.\nSandboxes stop getting tokens within 5 minutes, when they renew. Tokens already issued stay valid until they expire, within 10 minutes.\n"
        ),
        (Switch::Stop, false) => format!("Minting was already stopped for {target}.\n"),
        (Switch::Resume, true) => format!("{done} Minting resumed for {target}.\n"),
        (Switch::Resume, false) => format!("Minting was not stopped for {target}.\n"),
    }
}

#[cfg(test)]
mod tests;
