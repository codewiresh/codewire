//! `cw cache`: manage organization Build Cache OIDC rules and scope purges
//! (docs/dev/BUILD-CACHE.md, #5935).

use std::collections::HashMap;

use anyhow::Context;
use clap::{Args, Subcommand};
use codewire_client::{
    CreateCacheOidcRuleRequest, DeleteCacheOidcRuleRequest, GetCacheConfigRequest,
    ListCacheOidcRulesRequest, PurgeCacheScopeRequest, UpdateCacheConfigRequest,
};

use super::*;

#[derive(Debug, Args)]
pub(crate) struct CacheArgs {
    #[command(subcommand)]
    pub(crate) command: CacheCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CacheCommand {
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
    let cache = client.cache_service().context("init cache client")?;

    match args.command {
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

                let resp = cache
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
                if let Some(rule) = resp.into_owned().rule.as_option() {
                    println!(
                        "Created cache OIDC rule {} ({}, priority {})",
                        rule.id, rule.name, rule.priority
                    );
                }
            }
            CacheOidcCommand::List(list) => {
                let resp = cache
                    .list_cache_oidc_rules(ListCacheOidcRulesRequest {
                        org_id,
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("list cache OIDC rules: {e}"))?;
                let rules = resp.into_owned().rules;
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
                let resp = cache
                    .delete_cache_oidc_rule(DeleteCacheOidcRuleRequest {
                        org_id,
                        rule_id: rm.rule_id.clone(),
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("delete cache OIDC rule: {e}"))?;
                if resp.into_owned().deleted {
                    println!("Removed cache OIDC rule {}", rm.rule_id);
                } else {
                    println!("Cache OIDC rule {} not found", rm.rule_id);
                }
            }
        },
        CacheCommand::Purge(purge) => {
            let resp = cache
                .purge_cache_scope(PurgeCacheScopeRequest {
                    org_id,
                    scope: purge.scope.clone(),
                    prefix: purge.prefix,
                    ..Default::default()
                })
                .await
                .map_err(|e| anyhow::anyhow!("purge cache scope: {e}"))?;
            let owned = resp.into_owned();
            println!(
                "Purged scope {} (policy_version={})",
                purge.scope, owned.policy_version
            );
        }
        CacheCommand::Config(cfg) => {
            if let Some(enabled) = cfg.enabled {
                let resp = cache
                    .update_cache_config(UpdateCacheConfigRequest {
                        org_id,
                        enabled: Some(enabled),
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("update cache config: {e}"))?;
                if let Some(c) = resp.into_owned().config.as_option() {
                    println!(
                        "Cache enabled={} policy_version={}",
                        c.enabled, c.policy_version
                    );
                }
            } else {
                let resp = cache
                    .get_cache_config(GetCacheConfigRequest {
                        org_id,
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("get cache config: {e}"))?;
                if let Some(c) = resp.into_owned().config.as_option() {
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
