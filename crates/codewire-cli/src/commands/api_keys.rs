//! `cw api-keys`: an organization's API keys.

use super::*;
use codewire_client::{ApiKeyPermissionList, DeleteApiKeyRequest, ListApiKeysRequest};

/// Said whenever a key is made: permissions limit what a key may change,
/// never what it may run (`docs/dev/AUTH-POLICY.md`, "API key permissions
/// and expiry").
pub(crate) const EVERY_KEY_REACH: &str =
    "Every key can run commands, use files and run agents in the environments you can reach.";

#[derive(Debug, Subcommand)]
pub(crate) enum ApiKeyCommand {
    #[command(about = "Create an API key")]
    Create(ApiKeyCreateArgs),
    #[command(visible_alias = "ls", about = "List API keys")]
    List(ApiKeyListArgs),
    #[command(alias = "rm", about = "Delete an API key")]
    Delete(ApiKeyDeleteArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ApiKeyCreateArgs {
    #[arg(
        value_name = "NAME",
        help = "API key name; omit for an interactive walkthrough"
    )]
    pub(super) name: Option<String>,
    #[arg(
        long,
        value_name = "DAYS|never",
        value_parser = parse_key_expiry,
        help = "Expire after DAYS days, or never (0 also means never; default: never)"
    )]
    pub(super) expires: Option<KeyExpiry>,
    #[arg(
        long = "permission",
        value_name = "NAME",
        help = "A permission the key gets, such as write:environments; repeat for more \
                (default: every permission your role allows)"
    )]
    pub(super) permissions: Vec<String>,
    #[arg(
        long,
        conflicts_with = "permissions",
        help = "Give the key no permissions; it can still run commands, use files and run agents"
    )]
    pub(super) no_permissions: bool,
}

impl ApiKeyCreateArgs {
    /// The permission set to ask for; `None` asks for every permission the
    /// caller's role allows.
    pub(super) fn permission_list(&self) -> Option<ApiKeyPermissionList> {
        (self.no_permissions || !self.permissions.is_empty()).then(|| ApiKeyPermissionList {
            names: self.permissions.clone(),
            ..Default::default()
        })
    }
}

#[derive(Debug, Args)]
pub(crate) struct ApiKeyListArgs {
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct ApiKeyDeleteArgs {
    #[arg(value_name = "KEY_ID")]
    pub(super) key_id: String,
}

/// When a new key expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyExpiry {
    Never,
    Days(i32),
}

impl KeyExpiry {
    fn days(self) -> Option<i32> {
        match self {
            Self::Never => None,
            Self::Days(days) => Some(days),
        }
    }

    fn describe(self) -> String {
        match self {
            Self::Never => "never".to_owned(),
            Self::Days(1) => "in 1 day".to_owned(),
            Self::Days(days) => format!("in {days} days"),
        }
    }
}

pub(crate) fn parse_key_expiry(raw: &str) -> Result<KeyExpiry, String> {
    if raw.trim().eq_ignore_ascii_case("never") {
        return Ok(KeyExpiry::Never);
    }
    match raw.trim().parse::<i32>() {
        Ok(0) => Ok(KeyExpiry::Never),
        Ok(days) if days > 0 => Ok(KeyExpiry::Days(days)),
        _ => Err("expected a number of days, or never".to_owned()),
    }
}

pub(crate) async fn handle_api_keys_command(
    globals: &Globals,
    mut command: ApiKeyCommand,
) -> anyhow::Result<()> {
    let guided = super::additions::api_key_metadata(&mut command)?;
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let platform = resolve_platform(globals, &paths, &env)?;
    let orgs = organization_client(&platform)?
        .list_orgs()
        .await
        .context("list orgs")?;
    let org_id = if guided {
        super::additions::org_choice(&orgs, None)?.id.clone()
    } else {
        current_org_id(&platform, &orgs)?
    };
    let client = codewire_client(&platform)?;

    match command {
        ApiKeyCommand::Create(args) => {
            let name = trimmed_required(
                args.name.as_deref().context("API key name is required")?,
                "api key name",
            )?;
            let expires = args.expires.unwrap_or(KeyExpiry::Never);
            if guided {
                super::additions::review(
                    "Create API key?",
                    &[
                        ("Organization", org_id.clone()),
                        ("Name", name.to_owned()),
                        ("Expiry", expires.describe()),
                    ],
                )?;
            }
            let response = client
                .create_api_key(CreateApiKeyRequest {
                    org_id,
                    name: name.to_string(),
                    scopes: Vec::new(),
                    expires_in_days: expires.days(),
                    permissions: args.permission_list().into(),
                    ..Default::default()
                })
                .await
                .map_err(display_client_error)
                .context("create api key")?;
            println!("{}", response.key);
            let permissions = response
                .api_key
                .as_option()
                .map(|key| key.permissions.join(", "))
                .unwrap_or_default();
            eprint!("{}", format_created_api_key(&permissions, expires));
        }
        ApiKeyCommand::List(args) => {
            let keys = client
                .list_api_keys(ListApiKeysRequest {
                    org_id,
                    ..Default::default()
                })
                .await
                .map_err(display_client_error)
                .context("list api keys")?;
            match args.output {
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&api_key_list_json(&keys.api_keys))?
                ),
                OutputFormat::Text => {
                    print!(
                        "{}",
                        format_api_key_list_text(&keys.api_keys, time::OffsetDateTime::now_utc())
                    );
                }
            }
        }
        ApiKeyCommand::Delete(args) => {
            let key_id = trimmed_required(&args.key_id, "api key id")?;
            client
                .delete_api_key(DeleteApiKeyRequest {
                    org_id,
                    key_id: key_id.to_string(),
                    ..Default::default()
                })
                .await
                .map_err(display_client_error)
                .context("delete api key")?;
            eprintln!("API key deleted.");
        }
    }

    Ok(())
}

/// What `cw api-keys create` says on stderr after printing the secret.
pub(crate) fn format_created_api_key(permissions: &str, expires: KeyExpiry) -> String {
    let permissions = if permissions.is_empty() {
        "none"
    } else {
        permissions
    };
    format!(
        "Permissions: {permissions}\nExpires: {}\n{EVERY_KEY_REACH}\n",
        expires.describe()
    )
}

fn timestamp(value: Option<&buffa_types::Timestamp>) -> Option<time::OffsetDateTime> {
    value.and_then(|timestamp| time::OffsetDateTime::from_unix_timestamp(timestamp.seconds).ok())
}

fn rfc3339(value: Option<&buffa_types::Timestamp>) -> Option<String> {
    timestamp(value).map(crate::time_util::format_rfc3339_secs)
}

/// One key in `cw api-keys list --output json`.
#[derive(Debug, serde::Serialize, PartialEq)]
pub(crate) struct ApiKeyListEntry<'a> {
    id: &'a str,
    name: &'a str,
    key_prefix: &'a str,
    permissions: &'a [String],
    expires_at: Option<String>,
    last_used_at: Option<String>,
    created_at: Option<String>,
    disabled: bool,
}

pub(crate) fn api_key_list_json(keys: &[ApiKey]) -> Vec<ApiKeyListEntry<'_>> {
    keys.iter()
        .map(|key| ApiKeyListEntry {
            id: &key.id,
            name: &key.name,
            key_prefix: &key.key_prefix,
            permissions: &key.permissions,
            expires_at: rfc3339(key.expires_at.as_option()),
            last_used_at: rfc3339(key.last_used_at.as_option()),
            created_at: rfc3339(key.created_at.as_option()),
            disabled: key.disabled_at.as_option().is_some(),
        })
        .collect()
}

fn days_and_hours(seconds: i64) -> String {
    match seconds {
        ..3_600 => format!("{}m", (seconds / 60).max(1)),
        3_600..86_400 => format!("{}h", seconds / 3_600),
        _ => format!("{}d", seconds / 86_400),
    }
}

fn expiry_text(key: &ApiKey, now: time::OffsetDateTime) -> String {
    if key.disabled_at.as_option().is_some() {
        return "disabled".to_owned();
    }
    match timestamp(key.expires_at.as_option()) {
        None => "never".to_owned(),
        Some(at) if at <= now => "expired".to_owned(),
        Some(at) => format!("in {}", days_and_hours((at - now).whole_seconds())),
    }
}

fn last_used_text(key: &ApiKey, now: time::OffsetDateTime) -> String {
    match timestamp(key.last_used_at.as_option()) {
        None => "never".to_owned(),
        Some(at) => format!("{} ago", days_and_hours((now - at).whole_seconds().max(0))),
    }
}

/// `cw api-keys list` as text: one row a key, widths from the content, with
/// the permissions last so a long list never pushes a column out of line.
pub(crate) fn format_api_key_list_text(keys: &[ApiKey], now: time::OffsetDateTime) -> String {
    if keys.is_empty() {
        return "No API keys yet. Make one with `cw api-keys create NAME`.\n".to_owned();
    }
    let header = [
        "ID",
        "NAME",
        "PREFIX",
        "EXPIRES",
        "LAST USED",
        "PERMISSIONS",
    ];
    let rows: Vec<[String; 6]> = keys
        .iter()
        .map(|key| {
            [
                key.id.clone(),
                key.name.clone(),
                key.key_prefix.clone(),
                expiry_text(key, now),
                last_used_text(key, now),
                if key.permissions.is_empty() {
                    "none".to_owned()
                } else {
                    key.permissions.join(", ")
                },
            ]
        })
        .collect();
    let mut widths = header.map(str::len);
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: [&str; 6]| {
        let mut line = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index + 1 == cells.len() {
                line.push_str(cell);
            } else {
                line.push_str(&format!("{cell:<width$}  ", width = widths[index]));
            }
        }
        line.push('\n');
        line
    };
    let mut output = line(header);
    for row in &rows {
        output.push_str(&line(row.each_ref().map(String::as_str)));
    }
    output
}
