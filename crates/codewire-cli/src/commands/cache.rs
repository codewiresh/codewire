//! `cw cache`: manage organization Build Cache configuration, OIDC rules,
//! scope purges, status inspection, and workstation environment setup
//! (docs/dev/BUILD-CACHE.md, #5935, #7879).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, bail};
use clap::{Args, Subcommand, ValueEnum};
use codewire_client::{
    CacheOidcRule, CacheOrgConfig, CacheUsageSummary, CreateCacheOidcRuleRequest,
    DeleteCacheOidcRuleRequest, GetCacheConfigRequest, ListCacheOidcRulesRequest,
    PurgeCacheScopeRequest, UpdateCacheConfigRequest,
};
use serde::Serialize;
use url::Url;

use super::*;

#[derive(Debug, Args)]
pub(crate) struct CacheArgs {
    #[command(subcommand)]
    pub(crate) command: CacheCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CacheCommand {
    #[command(about = "Inspect organization build cache quota, usage, and active scopes")]
    Status(CacheStatusArgs),
    #[command(about = "Print workstation build cache environment variables using cw login")]
    Env(CacheEnvArgs),
    #[command(about = "Manage external CI OIDC trust rules for the build cache")]
    Oidc {
        #[command(subcommand)]
        command: CacheOidcCommand,
    },
    #[command(about = "Purge cached objects for one trust scope")]
    Purge(CachePurgeArgs),
    #[command(about = "Enable or inspect organization build cache configuration")]
    Config(CacheConfigArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CacheStatusArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CacheEnvShell {
    Sh,
    Fish,
    Powershell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CacheEnvProtocol {
    All,
    Sccache,
    Turbo,
    Gha,
}

#[derive(Debug, Args)]
pub(crate) struct CacheEnvArgs {
    #[arg(
        long,
        value_enum,
        default_value_t = CacheEnvShell::Sh,
        help = "Shell syntax for exported variables (sh, fish, powershell)"
    )]
    pub(crate) shell: CacheEnvShell,
    #[arg(
        long,
        value_enum,
        default_value_t = CacheEnvProtocol::All,
        help = "Tool protocol environment variables to emit"
    )]
    pub(crate) protocol: CacheEnvProtocol,
    #[arg(
        long,
        value_name = "URL",
        help = "Override cache service origin (defaults to CODEWIRE_CACHE_URL or server origin)"
    )]
    pub(crate) cache_url: Option<String>,
    #[arg(
        long,
        help = "Emit read-only workstation scopes (main only, omitting user/<id> write scope)"
    )]
    pub(crate) read_only: bool,
    #[arg(
        long = "cache-scope",
        visible_alias = "scope",
        value_name = "SCOPE",
        conflicts_with = "read_only",
        help = "Opt-in shared cache scope (user, shared, or shared/<slug>); defaults to active sandbox scope or user/<id>"
    )]
    pub(crate) cache_scope: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CacheOidcCommand {
    #[command(about = "Add an external CI OIDC rule (org admin)")]
    Add(Box<CacheOidcAddArgs>),
    #[command(visible_alias = "ls", about = "List configured external CI OIDC rules")]
    List(CacheListArgs),
    #[command(
        alias = "remove",
        about = "Remove an external CI OIDC rule (org admin)"
    )]
    Rm(CacheOidcRmArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CacheOidcAddArgs {
    #[arg(long, help = "Unique rule name within the organization")]
    pub(crate) name: String,
    #[arg(long, help = "OIDC issuer URL (https://...)")]
    pub(crate) issuer: String,
    #[arg(
        long,
        default_value_t = 100,
        help = "Evaluation priority (lower runs first)"
    )]
    pub(crate) priority: i32,
    #[arg(long, help = "Exact repository claim pin (e.g. org/repo)")]
    pub(crate) repository: Option<String>,
    #[arg(long, help = "Immutable repository_id claim pin")]
    pub(crate) repository_id: Option<String>,
    #[arg(long, help = "Exact repository_owner claim pin")]
    pub(crate) repository_owner: Option<String>,
    #[arg(long, help = "Immutable repository_owner_id claim pin")]
    pub(crate) repository_owner_id: Option<String>,
    #[arg(long = "ref", help = "Exact git ref claim pin (e.g. refs/heads/main)")]
    pub(crate) git_ref: Option<String>,
    #[arg(long, help = "Exact ref_type claim pin (branch or tag)")]
    pub(crate) ref_type: Option<String>,
    #[arg(long, help = "Exact event_name claim pin (e.g. push, pull_request)")]
    pub(crate) event_name: Option<String>,
    #[arg(long, help = "Exact workflow_ref claim pin")]
    pub(crate) workflow_ref: Option<String>,
    #[arg(long, help = "Exact actor claim pin")]
    pub(crate) actor: Option<String>,
    #[arg(
        long = "claim",
        value_name = "KEY=VALUE",
        help = "Additional exact-match OIDC claim pins"
    )]
    pub(crate) claims: Vec<String>,
    #[arg(long, value_delimiter = ',', help = "Ordered read scopes (e.g. main)")]
    pub(crate) read_scopes: Vec<String>,
    #[arg(
        long,
        help = "Static write scope (e.g. main) or template (e.g. pr/${pr})"
    )]
    pub(crate) write_scope: Option<String>,
    #[arg(long, value_delimiter = ',', default_values_t = vec!["webdav".to_owned(), "cas".to_owned()], help = "Allowed cache protocols")]
    pub(crate) protocols: Vec<String>,
    #[arg(
        long,
        default_value_t = 1800,
        help = "Maximum Cache Token lifetime in seconds (60..=3600)"
    )]
    pub(crate) max_ttl_secs: i32,
}

#[derive(Debug, Args)]
pub(crate) struct CacheListArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct CacheOidcRmArgs {
    #[arg(value_name = "RULE_ID", help = "ID of the OIDC rule to remove")]
    pub(crate) rule_id: String,
}

#[derive(Debug, Args)]
pub(crate) struct CachePurgeArgs {
    #[arg(long, help = "Scope to purge (e.g. pr/42, sandbox/<id>, main)")]
    pub(crate) scope: String,
    #[arg(
        long,
        default_value = "",
        help = "Optional object path prefix within the scope"
    )]
    pub(crate) prefix: String,
}

#[derive(Debug, Args)]
pub(crate) struct CacheConfigArgs {
    #[arg(
        long,
        help = "Enable or disable build cache for the active organization"
    )]
    pub(crate) enabled: Option<bool>,
}

pub(crate) async fn handle_cache_command(globals: &Globals, args: CacheArgs) -> anyhow::Result<()> {
    let org_id = resolve_platform_context(globals).await?.0;
    let client = crate::commands::guided_credentials::platform_client(globals)?;

    match args.command {
        CacheCommand::Status(status_args) => {
            let cfg_resp = client
                .get_cache_config(GetCacheConfigRequest {
                    org_id: org_id.clone(),
                    ..Default::default()
                })
                .await
                .map_err(|e| anyhow::anyhow!("get cache config: {e}"))?;
            let config = cfg_resp
                .config
                .into_option()
                .context("cache config missing from response")?;
            let usage = cfg_resp.usage.into_option();
            let rules_resp = client
                .list_cache_oidc_rules(ListCacheOidcRulesRequest {
                    org_id: org_id.clone(),
                    ..Default::default()
                })
                .await
                .map_err(|e| anyhow::anyhow!("list cache OIDC rules: {e}"))?;
            let session_scope = detect_session_cache_scope();
            let view = build_cache_status_view_with_details(
                &org_id,
                &config,
                usage.as_ref(),
                &rules_resp.rules,
                session_scope.as_ref(),
            );
            match status_args.output {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&view)?),
                OutputFormat::Text => print!("{}", render_cache_status_text(&view)),
            }
        }
        CacheCommand::Env(env_args) => {
            let env = OsEnv;
            let paths = ResolvePaths::from_env(&env)?;
            let platform = resolve_platform(globals, &paths, &env)?;
            let user =
                current_platform_user(&codewire_client(&platform)?, &platform.oauth_client()?)
                    .await
                    .context("resolve signed-in workstation user (run cw login)")?;

            let cfg_resp = client
                .get_cache_config(GetCacheConfigRequest {
                    org_id: org_id.clone(),
                    ..Default::default()
                })
                .await
                .map_err(|e| anyhow::anyhow!("get cache config: {e}"))?;
            let enabled = cfg_resp.config.as_option().is_some_and(|c| c.enabled);
            if !enabled {
                bail!(
                    "build cache is not enabled for this organization; run `cw cache config --enabled true`"
                );
            }

            let raw_cache_url = env_args
                .cache_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    std::env::var("CODEWIRE_CACHE_URL")
                        .ok()
                        .or_else(|| std::env::var("CODEWIRE_CACHE_ORIGIN").ok())
                        .map(|v| v.trim().to_owned())
                        .filter(|v| !v.is_empty())
                });
            let cache_url = match raw_cache_url {
                Some(explicit) => normalize_cache_origin(&explicit)?,
                None => derive_cache_origin_for_server(&platform.server_url)?,
            };

            let session_scope = detect_session_cache_scope();
            let plan = build_cache_env_plan_with_scope(
                &org_id,
                &user.id,
                &cache_url,
                env_args.protocol,
                env_args.read_only,
                env_args.cache_scope.as_deref(),
                session_scope.as_ref(),
            )?;
            match env_args.output {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&plan)?),
                OutputFormat::Text => print!("{}", render_cache_env_shell(&plan, env_args.shell)),
            }
        }
        CacheCommand::Oidc { command } => match command {
            CacheOidcCommand::Add(add) => {
                let add = *add;
                let mut match_claims: HashMap<String, String> = HashMap::new();
                if let Some(v) = add.repository {
                    match_claims.insert("repository".to_owned(), v);
                }
                if let Some(v) = add.repository_id {
                    match_claims.insert("repository_id".to_owned(), v);
                }
                if let Some(v) = add.repository_owner {
                    match_claims.insert("repository_owner".to_owned(), v);
                }
                if let Some(v) = add.repository_owner_id {
                    match_claims.insert("repository_owner_id".to_owned(), v);
                }
                if let Some(v) = add.git_ref {
                    match_claims.insert("ref".to_owned(), v);
                }
                if let Some(v) = add.ref_type {
                    match_claims.insert("ref_type".to_owned(), v);
                }
                if let Some(v) = add.event_name {
                    match_claims.insert("event_name".to_owned(), v);
                }
                if let Some(v) = add.workflow_ref {
                    match_claims.insert("workflow_ref".to_owned(), v);
                }
                if let Some(v) = add.actor {
                    match_claims.insert("actor".to_owned(), v);
                }
                for pair in add.claims {
                    let (k, v) = pair
                        .split_once('=')
                        .with_context(|| format!("invalid --claim {pair:?}, expected KEY=VALUE"))?;
                    match_claims.insert(k.trim().to_owned(), v.trim().to_owned());
                }

                let resp = client
                    .create_cache_oidc_rule(CreateCacheOidcRuleRequest {
                        org_id,
                        priority: add.priority,
                        name: add.name,
                        issuer: add.issuer,
                        match_claims: match_claims.into_iter().collect(),
                        read_scopes: add.read_scopes,
                        write_scope_template: add.write_scope.unwrap_or_default(),
                        allowed_protocols: add.protocols,
                        max_ttl_secs: add.max_ttl_secs,
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("create cache OIDC rule: {e}"))?;
                if let Some(rule) = resp.rule.as_option() {
                    println!(
                        "Created cache OIDC rule {} ({}, priority {})",
                        rule.id, rule.name, rule.priority
                    );
                }
            }
            CacheOidcCommand::List(list) => {
                let resp = client
                    .list_cache_oidc_rules(ListCacheOidcRulesRequest {
                        org_id,
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("list cache OIDC rules: {e}"))?;
                let rules = resp.rules;
                if matches!(list.output, OutputFormat::Json) {
                    let rows: Vec<_> = rules
                        .iter()
                        .map(|r| {
                            serde_json::json!({
                                "id": r.id,
                                "priority": r.priority,
                                "name": r.name,
                                "issuer": r.issuer,
                                "write_scope_template": r.write_scope_template,
                                "read_scopes": r.read_scopes,
                                "allowed_protocols": r.allowed_protocols,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                } else if rules.is_empty() {
                    println!("No cache OIDC rules configured.");
                } else {
                    println!("PRIORITY  ID  NAME  ISSUER  WRITE  READ");
                    for r in rules {
                        let ws = if r.write_scope_template.is_empty() {
                            "-"
                        } else {
                            &r.write_scope_template
                        };
                        println!(
                            "{:<8}  {}  {}  {}  {}  {}",
                            r.priority,
                            r.id,
                            r.name,
                            r.issuer,
                            ws,
                            r.read_scopes.join(",")
                        );
                    }
                }
            }
            CacheOidcCommand::Rm(rm) => {
                let resp = client
                    .delete_cache_oidc_rule(DeleteCacheOidcRuleRequest {
                        org_id,
                        rule_id: rm.rule_id.clone(),
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("delete cache OIDC rule: {e}"))?;
                if resp.deleted {
                    println!("Removed cache OIDC rule {}", rm.rule_id);
                } else {
                    println!("Cache OIDC rule {} not found", rm.rule_id);
                }
            }
        },
        CacheCommand::Purge(purge) => {
            let resp = client
                .purge_cache_scope(PurgeCacheScopeRequest {
                    org_id,
                    scope: purge.scope.clone(),
                    prefix: purge.prefix,
                    ..Default::default()
                })
                .await
                .map_err(|e| anyhow::anyhow!("purge cache scope: {e}"))?;
            println!(
                "Purged scope {} (policy_version={})",
                purge.scope, resp.policy_version
            );
        }
        CacheCommand::Config(cfg) => {
            if let Some(enabled) = cfg.enabled {
                let resp = client
                    .update_cache_config(UpdateCacheConfigRequest {
                        org_id,
                        enabled: Some(enabled),
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("update cache config: {e}"))?;
                if let Some(c) = resp.config.as_option() {
                    println!(
                        "Cache enabled={} policy_version={}",
                        c.enabled, c.policy_version
                    );
                }
            } else {
                let resp = client
                    .get_cache_config(GetCacheConfigRequest {
                        org_id,
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("get cache config: {e}"))?;
                if let Some(c) = resp.config.as_option() {
                    println!(
                        "Cache enabled={} quota_bytes={} policy_version={}",
                        c.enabled, c.quota_bytes, c.policy_version
                    );
                }
            }
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct SessionCacheScope {
    pub(crate) write_scope: Option<String>,
    pub(crate) read_scopes: Vec<String>,
}

fn detect_session_cache_scope() -> Option<SessionCacheScope> {
    let write_scope = std::env::var("CODEWIRE_CACHE_WRITE_SCOPE")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    let read_scopes: Vec<String> = std::env::var("CODEWIRE_CACHE_READ_SCOPES")
        .ok()
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if write_scope.is_none() && read_scopes.is_empty() {
        None
    } else {
        Some(SessionCacheScope {
            write_scope,
            read_scopes,
        })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct CacheStatusView {
    pub(crate) org_id: String,
    pub(crate) enabled: bool,
    pub(crate) quota_bytes: u64,
    pub(crate) stored_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) included_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) overage_bytes: Option<u64>,
    pub(crate) hit_rate: Option<f64>,
    pub(crate) protected_reserve_pct: i32,
    pub(crate) default_ttl_days: i32,
    pub(crate) policy_version: i64,
    pub(crate) oidc_rule_count: usize,
    pub(crate) active_scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) session_write_scope: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) session_read_scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct CacheEnvPlan {
    pub(crate) org_id: String,
    pub(crate) user_id: String,
    pub(crate) cache_url: String,
    pub(crate) read_scopes: Vec<String>,
    pub(crate) write_scope: Option<String>,
    pub(crate) env: BTreeMap<String, String>,
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.1} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
pub(crate) fn build_cache_status_view(
    org_id: &str,
    config: &CacheOrgConfig,
    rules: &[CacheOidcRule],
) -> CacheStatusView {
    build_cache_status_view_with_details(org_id, config, None, rules, None)
}

#[cfg(test)]
pub(crate) fn build_cache_status_view_with_session(
    org_id: &str,
    config: &CacheOrgConfig,
    rules: &[CacheOidcRule],
    session_scope: Option<&SessionCacheScope>,
) -> CacheStatusView {
    build_cache_status_view_with_details(org_id, config, None, rules, session_scope)
}

pub(crate) fn build_cache_status_view_with_details(
    org_id: &str,
    config: &CacheOrgConfig,
    usage: Option<&CacheUsageSummary>,
    rules: &[CacheOidcRule],
    session_scope: Option<&SessionCacheScope>,
) -> CacheStatusView {
    let mut scopes = BTreeSet::new();
    if config.enabled {
        scopes.insert("main".to_owned());
    }
    for rule in rules {
        for scope in &rule.read_scopes {
            let trimmed = scope.trim();
            if !trimmed.is_empty() {
                scopes.insert(trimmed.to_owned());
            }
        }
        let ws = rule.write_scope_template.trim();
        if !ws.is_empty() {
            scopes.insert(ws.to_owned());
        }
    }
    let mut session_write_scope = None;
    let mut session_read_scopes = Vec::new();
    if let Some(session) = session_scope {
        if let Some(ref ws) = session.write_scope {
            scopes.insert(ws.clone());
            session_write_scope = Some(ws.clone());
        }
        for rs in &session.read_scopes {
            scopes.insert(rs.clone());
            session_read_scopes.push(rs.clone());
        }
    }

    let (stored_bytes, included_bytes, overage_bytes) = match usage {
        Some(summary) => {
            let included = if summary.included_bytes > 0 {
                u64::try_from(summary.included_bytes).ok()
            } else {
                None
            };
            if summary.has_usage_sample {
                (
                    u64::try_from(summary.active_bytes).ok(),
                    included,
                    u64::try_from(summary.overage_bytes).ok(),
                )
            } else {
                (None, included, None)
            }
        }
        None => (None, None, None),
    };

    CacheStatusView {
        org_id: org_id.to_owned(),
        enabled: config.enabled,
        quota_bytes: u64::try_from(config.quota_bytes).unwrap_or(0),
        stored_bytes,
        included_bytes,
        overage_bytes,
        hit_rate: None,
        protected_reserve_pct: config.protected_reserve_pct,
        default_ttl_days: config.default_ttl_days,
        policy_version: config.policy_version,
        oidc_rule_count: rules.len(),
        active_scopes: scopes.into_iter().collect(),
        session_write_scope,
        session_read_scopes,
    }
}

pub(crate) fn render_cache_status_text(view: &CacheStatusView) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let state = if view.enabled { "enabled" } else { "disabled" };
    let stored = match view.stored_bytes {
        Some(bytes) => match (view.overage_bytes, view.included_bytes) {
            (Some(overage), Some(included)) if overage > 0 => format!(
                "{} ({} over {} included)",
                format_bytes(bytes),
                format_bytes(overage),
                format_bytes(included)
            ),
            (_, Some(included)) => {
                format!(
                    "{} ({} included)",
                    format_bytes(bytes),
                    format_bytes(included)
                )
            }
            _ => format_bytes(bytes),
        },
        None => "not available".to_owned(),
    };
    let hit_rate = view
        .hit_rate
        .map(|r| format!("{:.1}%", r * 100.0))
        .unwrap_or_else(|| "not available".to_owned());
    let scopes = if view.active_scopes.is_empty() {
        "none".to_owned()
    } else {
        view.active_scopes.join(", ")
    };

    // Writing to a String is infallible.
    let _ = writeln!(out, "Build cache: {state}");
    let _ = writeln!(out, "  Quota:         {}", format_bytes(view.quota_bytes));
    let _ = writeln!(out, "  Stored:        {stored}");
    let _ = writeln!(out, "  Hit rate:      {hit_rate}");
    let _ = writeln!(
        out,
        "  Reserve:       {}% protected · {}d TTL",
        view.protected_reserve_pct, view.default_ttl_days
    );
    let _ = writeln!(out, "  OIDC rules:    {}", view.oidc_rule_count);
    let _ = writeln!(out, "  Active scopes: {scopes}");
    if view.session_write_scope.is_some() || !view.session_read_scopes.is_empty() {
        let write_label = view.session_write_scope.as_deref().unwrap_or("read-only");
        let read_label = if view.session_read_scopes.is_empty() {
            "none".to_owned()
        } else {
            view.session_read_scopes.join(", ")
        };
        let _ = writeln!(
            out,
            "  Session scope: write={write_label} · read={read_label}"
        );
    }
    if !view.enabled {
        let _ = writeln!(out, "\nNext:\n  cw cache config --enabled true");
    }
    out
}

pub(crate) fn normalize_cache_origin(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed).with_context(|| format!("invalid cache URL {trimmed:?}"))?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        bail!("cache URL must be an http(s) origin without credentials, query, or fragment");
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

pub(crate) fn derive_cache_origin_for_server(raw_server_url: &str) -> anyhow::Result<String> {
    let server = Url::parse(raw_server_url.trim())
        .with_context(|| format!("invalid server URL {raw_server_url:?}"))?;
    if !matches!(server.scheme(), "http" | "https") {
        bail!("server URL must use http or https");
    }
    let host = server.host_str().context("server URL is missing a host")?;
    let cache_host = if host.starts_with("cache.") {
        host.to_owned()
    } else if let Some(rest) = host
        .strip_prefix("app.")
        .or_else(|| host.strip_prefix("api."))
        .or_else(|| host.strip_prefix("www."))
    {
        format!("cache.{rest}")
    } else {
        format!("cache.{host}")
    };
    let port_suffix = server.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!("{}://{cache_host}{port_suffix}", server.scheme()))
}

pub(crate) fn derive_workstation_scopes(
    user_id: &str,
    read_only: bool,
) -> anyhow::Result<(Option<String>, Vec<String>)> {
    if read_only {
        return Ok((None, vec!["main".to_owned()]));
    }
    let trimmed = user_id.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        bail!("signed-in user ID cannot form a valid workstation cache scope");
    }
    let write_scope = format!("user/{trimmed}");
    if write_scope.len() > 64 {
        bail!("workstation cache scope exceeds 64 characters");
    }
    Ok((
        Some(write_scope.clone()),
        vec![write_scope, "main".to_owned()],
    ))
}

#[cfg(test)]
pub(crate) fn build_cache_env_plan(
    org_id: &str,
    user_id: &str,
    cache_url: &str,
    protocol: CacheEnvProtocol,
    read_only: bool,
) -> anyhow::Result<CacheEnvPlan> {
    build_cache_env_plan_with_scope(org_id, user_id, cache_url, protocol, read_only, None, None)
}

pub(crate) fn build_cache_env_plan_with_scope(
    org_id: &str,
    user_id: &str,
    cache_url: &str,
    protocol: CacheEnvProtocol,
    read_only: bool,
    requested_scope: Option<&str>,
    session_scope: Option<&SessionCacheScope>,
) -> anyhow::Result<CacheEnvPlan> {
    let base = normalize_cache_origin(cache_url)?;
    let (write_scope, read_scopes) = if read_only {
        (None, vec!["main".to_owned()])
    } else if let Some(raw_scope) = requested_scope.map(str::trim).filter(|s| !s.is_empty()) {
        codewire_project::validate_opt_in_cache_scope(raw_scope)
            .context("invalid --cache-scope")?;
        if raw_scope == "user" {
            derive_workstation_scopes(user_id, false)?
        } else {
            let scope = raw_scope.to_owned();
            (Some(scope.clone()), vec![scope, "main".to_owned()])
        }
    } else if let Some(session) = session_scope {
        let ws = session.write_scope.clone();
        let rs = if session.read_scopes.is_empty() {
            match ws.clone() {
                Some(w) => vec![w, "main".to_owned()],
                None => vec!["main".to_owned()],
            }
        } else {
            session.read_scopes.clone()
        };
        (ws, rs)
    } else {
        derive_workstation_scopes(user_id, false)?
    };

    let mut env = BTreeMap::new();
    env.insert("CODEWIRE_CACHE_URL".to_owned(), base.clone());
    env.insert("CODEWIRE_CACHE_ORG_ID".to_owned(), org_id.to_owned());
    env.insert(
        "CODEWIRE_CACHE_READ_SCOPES".to_owned(),
        read_scopes.join(","),
    );
    if let Some(ref ws) = write_scope {
        env.insert("CODEWIRE_CACHE_WRITE_SCOPE".to_owned(), ws.clone());
    }

    if matches!(protocol, CacheEnvProtocol::All | CacheEnvProtocol::Sccache) {
        env.insert(
            "SCCACHE_WEBDAV_ENDPOINT".to_owned(),
            format!("{base}/v1/webdav"),
        );
        env.insert(
            "SCCACHE_WEBDAV_DISABLE_CREATE_DIR".to_owned(),
            "true".to_owned(),
        );
        env.insert("RUSTC_WRAPPER".to_owned(), "sccache".to_owned());
        env.insert("CARGO_INCREMENTAL".to_owned(), "0".to_owned());
    }
    if matches!(protocol, CacheEnvProtocol::All | CacheEnvProtocol::Turbo) {
        env.insert("TURBO_API".to_owned(), format!("{base}/v1/turbo"));
        env.insert("TURBO_TEAM".to_owned(), org_id.to_owned());
    }
    if matches!(protocol, CacheEnvProtocol::All | CacheEnvProtocol::Gha) {
        env.insert("ACTIONS_RESULTS_URL".to_owned(), format!("{base}/v1/gha/"));
        env.insert("ACTIONS_CACHE_SERVICE_V2".to_owned(), "true".to_owned());
    }

    Ok(CacheEnvPlan {
        org_id: org_id.to_owned(),
        user_id: user_id.to_owned(),
        cache_url: base,
        read_scopes,
        write_scope,
        env,
    })
}

fn shell_quote_single(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn fish_quote_single(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn powershell_quote_single(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

pub(crate) fn render_cache_env_shell(plan: &CacheEnvPlan, shell: CacheEnvShell) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    for (key, value) in &plan.env {
        // Writing to a String is infallible.
        match shell {
            CacheEnvShell::Sh => {
                let _ = writeln!(out, "export {key}={}", shell_quote_single(value));
            }
            CacheEnvShell::Fish => {
                let _ = writeln!(out, "set -gx {key} {}", fish_quote_single(value));
            }
            CacheEnvShell::Powershell => {
                let _ = writeln!(out, "$env:{key} = {}", powershell_quote_single(value));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_status_view_and_text_render_quota_and_deduped_scopes() {
        let cfg = CacheOrgConfig {
            org_id: "org-1".to_owned(),
            enabled: true,
            quota_bytes: 25 * 1024 * 1024 * 1024,
            protected_reserve_pct: 50,
            default_ttl_days: 14,
            policy_version: 3,
            ..Default::default()
        };
        let rules = vec![
            CacheOidcRule {
                id: "r1".to_owned(),
                org_id: "org-1".to_owned(),
                priority: 10,
                name: "ci-pr".to_owned(),
                issuer: "https://oidc.example.test".to_owned(),
                read_scopes: vec!["main".to_owned()],
                write_scope_template: "pr/${pr}".to_owned(),
                ..Default::default()
            },
            CacheOidcRule {
                id: "r2".to_owned(),
                org_id: "org-1".to_owned(),
                priority: 20,
                name: "ci-release".to_owned(),
                issuer: "https://oidc.example.test".to_owned(),
                read_scopes: vec!["release".to_owned(), "main".to_owned()],
                write_scope_template: "release".to_owned(),
                ..Default::default()
            },
        ];

        let view = build_cache_status_view("org-1", &cfg, &rules);
        assert!(view.enabled);
        assert_eq!(view.quota_bytes, 25 * 1024 * 1024 * 1024);
        assert_eq!(view.active_scopes, vec!["main", "pr/${pr}", "release"]);
        assert_eq!(view.oidc_rule_count, 2);

        let text = render_cache_status_text(&view);
        assert!(text.contains("Build cache: enabled"));
        assert!(text.contains("25.0 GiB"));
        assert!(text.contains("main, pr/${pr}, release"));
        assert!(!text.contains("cw cache config --enabled true"));
    }

    #[test]
    fn cache_status_populates_sampled_stored_and_overage_bytes() {
        let cfg = CacheOrgConfig {
            org_id: "org-1".to_owned(),
            enabled: true,
            quota_bytes: 25 * 1024 * 1024 * 1024,
            protected_reserve_pct: 50,
            default_ttl_days: 14,
            policy_version: 4,
            ..Default::default()
        };
        let within_quota = CacheUsageSummary {
            active_bytes: 3 * 1024 * 1024 * 1024,
            included_bytes: 10 * 1024 * 1024 * 1024,
            overage_bytes: 0,
            has_usage_sample: true,
            ..Default::default()
        };
        let view =
            build_cache_status_view_with_details("org-1", &cfg, Some(&within_quota), &[], None);
        assert_eq!(view.stored_bytes, Some(3 * 1024 * 1024 * 1024));
        assert_eq!(view.included_bytes, Some(10 * 1024 * 1024 * 1024));
        assert_eq!(view.overage_bytes, Some(0));
        let text = render_cache_status_text(&view);
        assert!(text.contains("Stored:        3.0 GiB (10.0 GiB included)"));

        let over_quota = CacheUsageSummary {
            active_bytes: 12 * 1024 * 1024 * 1024,
            included_bytes: 10 * 1024 * 1024 * 1024,
            overage_bytes: 2 * 1024 * 1024 * 1024,
            has_usage_sample: true,
            ..Default::default()
        };
        let over_view =
            build_cache_status_view_with_details("org-1", &cfg, Some(&over_quota), &[], None);
        let over_text = render_cache_status_text(&over_view);
        assert!(over_text.contains("Stored:        12.0 GiB (2.0 GiB over 10.0 GiB included)"));

        let unsampled = CacheUsageSummary {
            active_bytes: 0,
            included_bytes: 10 * 1024 * 1024 * 1024,
            overage_bytes: 0,
            has_usage_sample: false,
            ..Default::default()
        };
        let unsampled_view =
            build_cache_status_view_with_details("org-1", &cfg, Some(&unsampled), &[], None);
        assert_eq!(unsampled_view.stored_bytes, None);
        assert_eq!(unsampled_view.overage_bytes, None);
        assert_eq!(unsampled_view.included_bytes, Some(10 * 1024 * 1024 * 1024));
        assert!(render_cache_status_text(&unsampled_view).contains("Stored:        not available"));
    }

    #[test]
    fn cache_status_disabled_prints_enable_next_step() {
        let cfg = CacheOrgConfig {
            org_id: "org-1".to_owned(),
            enabled: false,
            quota_bytes: 1024 * 1024,
            protected_reserve_pct: 50,
            default_ttl_days: 14,
            policy_version: 1,
            ..Default::default()
        };
        let view = build_cache_status_view("org-1", &cfg, &[]);
        assert!(view.active_scopes.is_empty());
        let text = render_cache_status_text(&view);
        assert!(text.contains("Build cache: disabled"));
        assert!(text.contains("cw cache config --enabled true"));
    }

    #[test]
    fn derive_cache_origin_maps_standard_server_urls() {
        assert_eq!(
            derive_cache_origin_for_server("https://codewire.sh").expect("bare domain"),
            "https://cache.codewire.sh"
        );
        assert_eq!(
            derive_cache_origin_for_server("https://app.example.test").expect("app subdomain"),
            "https://cache.example.test"
        );
        assert_eq!(
            derive_cache_origin_for_server("https://api.example.test:8443").expect("with port"),
            "https://cache.example.test:8443"
        );
        assert_eq!(
            derive_cache_origin_for_server("https://cache.example.test").expect("already cache"),
            "https://cache.example.test"
        );
        assert!(derive_cache_origin_for_server("ftp://example.test").is_err());
    }

    #[test]
    fn workstation_env_plan_sets_user_write_scope_and_ro_main() {
        let plan = build_cache_env_plan(
            "org-123",
            "User-42",
            "https://cache.example.test/",
            CacheEnvProtocol::All,
            false,
        )
        .expect("build env plan");
        assert_eq!(plan.write_scope.as_deref(), Some("user/user-42"));
        assert_eq!(plan.read_scopes, vec!["user/user-42", "main"]);
        assert_eq!(
            plan.env.get("SCCACHE_WEBDAV_ENDPOINT").map(String::as_str),
            Some("https://cache.example.test/v1/webdav")
        );
        assert_eq!(
            plan.env.get("TURBO_API").map(String::as_str),
            Some("https://cache.example.test/v1/turbo")
        );
        assert_eq!(
            plan.env.get("TURBO_TEAM").map(String::as_str),
            Some("org-123")
        );
        assert_eq!(
            plan.env.get("ACTIONS_RESULTS_URL").map(String::as_str),
            Some("https://cache.example.test/v1/gha/")
        );
        assert_eq!(
            plan.env.get("ACTIONS_CACHE_SERVICE_V2").map(String::as_str),
            Some("true")
        );

        let sh = render_cache_env_shell(&plan, CacheEnvShell::Sh);
        assert!(sh.contains("export CODEWIRE_CACHE_WRITE_SCOPE='user/user-42'\n"));
        let fish = render_cache_env_shell(&plan, CacheEnvShell::Fish);
        assert!(fish.contains("set -gx CODEWIRE_CACHE_WRITE_SCOPE 'user/user-42'\n"));
        let ps = render_cache_env_shell(&plan, CacheEnvShell::Powershell);
        assert!(ps.contains("$env:CODEWIRE_CACHE_WRITE_SCOPE = 'user/user-42'\n"));
    }

    #[test]
    fn workstation_env_plan_supports_read_only_protocol_filter_and_rejects_bad_user() {
        let ro = build_cache_env_plan(
            "org-123",
            "user-42",
            "https://cache.example.test",
            CacheEnvProtocol::Turbo,
            true,
        )
        .expect("ro turbo plan");
        assert_eq!(ro.write_scope, None);
        assert_eq!(ro.read_scopes, vec!["main"]);
        assert!(!ro.env.contains_key("CODEWIRE_CACHE_WRITE_SCOPE"));
        assert!(ro.env.contains_key("TURBO_API"));
        assert!(!ro.env.contains_key("SCCACHE_WEBDAV_ENDPOINT"));
        assert!(!ro.env.contains_key("ACTIONS_RESULTS_URL"));

        assert!(
            build_cache_env_plan(
                "org-123",
                "../escape",
                "https://cache.example.test",
                CacheEnvProtocol::All,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn cache_status_and_env_reflect_active_shared_and_session_scopes() {
        let cfg = CacheOrgConfig {
            org_id: "org-1".to_owned(),
            enabled: true,
            quota_bytes: 10 * 1024 * 1024 * 1024,
            protected_reserve_pct: 50,
            default_ttl_days: 14,
            policy_version: 2,
            ..Default::default()
        };
        let session = SessionCacheScope {
            write_scope: Some("shared/rust-sccache".to_owned()),
            read_scopes: vec!["shared/rust-sccache".to_owned(), "main".to_owned()],
        };
        let view = build_cache_status_view_with_session("org-1", &cfg, &[], Some(&session));
        assert_eq!(
            view.session_write_scope.as_deref(),
            Some("shared/rust-sccache")
        );
        assert_eq!(
            view.session_read_scopes,
            vec!["shared/rust-sccache", "main"]
        );
        assert!(
            view.active_scopes
                .contains(&"shared/rust-sccache".to_owned())
        );
        let text = render_cache_status_text(&view);
        assert!(
            text.contains(
                "Session scope: write=shared/rust-sccache · read=shared/rust-sccache, main"
            )
        );

        // Explicit --cache-scope shared/rust-sccache emits that scope.
        let shared = build_cache_env_plan_with_scope(
            "org-1",
            "user-42",
            "https://cache.example.test",
            CacheEnvProtocol::Sccache,
            false,
            Some("shared/rust-sccache"),
            None,
        )
        .expect("shared scope env plan");
        assert_eq!(shared.write_scope.as_deref(), Some("shared/rust-sccache"));
        assert_eq!(shared.read_scopes, vec!["shared/rust-sccache", "main"]);
        assert_eq!(
            shared
                .env
                .get("CODEWIRE_CACHE_WRITE_SCOPE")
                .map(String::as_str),
            Some("shared/rust-sccache")
        );
        assert_eq!(
            shared
                .env
                .get("CODEWIRE_CACHE_READ_SCOPES")
                .map(String::as_str),
            Some("shared/rust-sccache,main")
        );

        // Unset --cache-scope inside a sandbox honors active session scope.
        let inherited = build_cache_env_plan_with_scope(
            "org-1",
            "user-42",
            "https://cache.example.test",
            CacheEnvProtocol::Sccache,
            false,
            None,
            Some(&session),
        )
        .expect("inherited session env plan");
        assert_eq!(
            inherited.write_scope.as_deref(),
            Some("shared/rust-sccache")
        );
        assert_eq!(inherited.read_scopes, vec!["shared/rust-sccache", "main"]);

        // Protected and cross-user scopes are refused.
        for bad in [
            "main",
            "release",
            "user/other",
            "shared/../main",
            "shared/Upper",
        ] {
            assert!(
                build_cache_env_plan_with_scope(
                    "org-1",
                    "user-42",
                    "https://cache.example.test",
                    CacheEnvProtocol::All,
                    false,
                    Some(bad),
                    None,
                )
                .is_err(),
                "scope {bad:?} must be refused"
            );
        }
    }
}
