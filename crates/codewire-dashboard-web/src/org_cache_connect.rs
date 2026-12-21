//! Dashboard Connect adapter for `CacheService` (`#7880`).

use std::collections::BTreeMap;

use axum::http::HeaderValue;
use buffa_types::Timestamp;
use chrono::{DateTime, SecondsFormat};
use codewire_proto::codewire::v1::{
    CacheOidcRule, CacheOrgConfig, CacheServiceClient, CacheUsageSummary,
    CreateCacheOidcRuleRequest, DeleteCacheOidcRuleRequest, GetCacheConfigRequest,
    ListCacheOidcRulesRequest, PurgeCacheScopeRequest, UpdateCacheConfigRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{state::AppState, transport::BrowserTransport};

pub(crate) const BYTES_PER_GIB: i64 = 1_073_741_824;
const NANO_EUR_PER_EUR: f64 = 1_000_000_000.0;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OrgCacheConfigData {
    pub(crate) enabled: bool,
    pub(crate) quota_bytes: i64,
    pub(crate) protected_reserve_pct: i32,
    pub(crate) default_ttl_days: i32,
    pub(crate) policy_version: i64,
    pub(crate) updated_at: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OrgCacheUsageData {
    pub(crate) active_bytes: i64,
    pub(crate) included_bytes: i64,
    pub(crate) overage_bytes: i64,
    pub(crate) overage_rate_nano_eur_per_gib_hour: i64,
    pub(crate) plan_key: String,
    pub(crate) rate_card: String,
    pub(crate) has_usage_sample: bool,
    pub(crate) last_sampled_at: String,
}

impl OrgCacheUsageData {
    pub(crate) fn status_tone(&self) -> &'static str {
        if !self.has_usage_sample {
            ""
        } else if self.overage_bytes > 0 {
            "warning"
        } else {
            "success"
        }
    }

    pub(crate) fn status_i18n_key(&self) -> &'static str {
        if !self.has_usage_sample {
            "org.cache.usage_status_unsampled"
        } else if self.overage_bytes > 0 {
            "org.cache.usage_status_overage"
        } else {
            "org.cache.usage_status_within_quota"
        }
    }

    pub(crate) fn active_text(&self) -> String {
        format_bytes(self.active_bytes)
    }

    pub(crate) fn included_text(&self) -> String {
        format_bytes(self.included_bytes)
    }

    pub(crate) fn overage_text(&self) -> String {
        format_bytes(self.overage_bytes)
    }

    pub(crate) fn overage_rate_text(&self) -> Option<String> {
        if self.overage_rate_nano_eur_per_gib_hour <= 0 {
            return None;
        }
        let eur_per_gib_hour = (self.overage_rate_nano_eur_per_gib_hour as f64) / NANO_EUR_PER_EUR;
        let formatted = format!("{eur_per_gib_hour:.6}");
        let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
        Some(format!("€{trimmed}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrgCacheOidcRuleRow {
    pub(crate) id: String,
    pub(crate) priority: i32,
    pub(crate) name: String,
    pub(crate) issuer: String,
    pub(crate) match_claims_summary: String,
    pub(crate) read_scopes: String,
    pub(crate) write_scope_template: String,
    pub(crate) allowed_protocols: String,
    pub(crate) max_ttl_secs: i32,
    pub(crate) created_at: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OrgCachePageData {
    pub(crate) config: OrgCacheConfigData,
    pub(crate) usage: OrgCacheUsageData,
    pub(crate) oidc_rules: Vec<OrgCacheOidcRuleRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreateOidcRuleParams {
    pub(crate) priority: i32,
    pub(crate) name: String,
    pub(crate) issuer: String,
    pub(crate) match_claims: BTreeMap<String, String>,
    pub(crate) read_scopes: Vec<String>,
    pub(crate) write_scope_template: String,
    pub(crate) allowed_protocols: Vec<String>,
    pub(crate) max_ttl_secs: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OrgCachePurgeOutcome {
    pub(crate) deleted_objects: i64,
    pub(crate) policy_version: i64,
}

pub(crate) fn format_bytes(bytes: i64) -> String {
    let clamped = bytes.max(0);
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let value = clamped as f64;
    if value >= TIB {
        format_decimal(value / TIB, "TiB")
    } else if value >= GIB {
        format_decimal(value / GIB, "GiB")
    } else if value >= MIB {
        format_decimal(value / MIB, "MiB")
    } else if value >= KIB {
        format_decimal(value / KIB, "KiB")
    } else {
        format!("{clamped} B")
    }
}

fn format_decimal(amount: f64, unit: &str) -> String {
    let rounded = format!("{amount:.2}");
    let trimmed = rounded.trim_end_matches('0').trim_end_matches('.');
    format!("{trimmed} {unit}")
}

fn client(state: &AppState, cookie: HeaderValue) -> CacheServiceClient<BrowserTransport> {
    CacheServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(std::time::Duration::from_secs(20)),
    )
}

fn format_timestamp(ts: Option<Timestamp>) -> String {
    let Some(ts) = ts else {
        return String::new();
    };
    let nanos = u32::try_from(ts.nanos).unwrap_or(0);
    DateTime::from_timestamp(ts.seconds, nanos)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_default()
}

fn config_from_proto(config: Option<CacheOrgConfig>) -> OrgCacheConfigData {
    let Some(cfg) = config else {
        return OrgCacheConfigData::default();
    };
    OrgCacheConfigData {
        enabled: cfg.enabled,
        quota_bytes: cfg.quota_bytes.max(0),
        protected_reserve_pct: cfg.protected_reserve_pct,
        default_ttl_days: cfg.default_ttl_days,
        policy_version: cfg.policy_version,
        updated_at: format_timestamp(cfg.updated_at.into_option()),
    }
}

fn usage_from_proto(usage: Option<CacheUsageSummary>) -> OrgCacheUsageData {
    let Some(u) = usage else {
        return OrgCacheUsageData::default();
    };
    OrgCacheUsageData {
        active_bytes: u.active_bytes.max(0),
        included_bytes: u.included_bytes.max(0),
        overage_bytes: u.overage_bytes.max(0),
        overage_rate_nano_eur_per_gib_hour: u.overage_rate_nano_eur_per_gib_hour.max(0),
        plan_key: u.plan_key,
        rate_card: u.rate_card,
        has_usage_sample: u.has_usage_sample,
        last_sampled_at: format_timestamp(u.last_sampled_at.into_option()),
    }
}

fn rule_from_proto(rule: CacheOidcRule) -> OrgCacheOidcRuleRow {
    let sorted_claims: BTreeMap<String, String> = rule.match_claims.into_iter().collect();
    let match_claims_summary = sorted_claims
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    OrgCacheOidcRuleRow {
        id: rule.id,
        priority: rule.priority,
        name: rule.name,
        issuer: rule.issuer,
        match_claims_summary,
        read_scopes: rule.read_scopes.join(", "),
        write_scope_template: rule.write_scope_template,
        allowed_protocols: rule.allowed_protocols.join(", "),
        max_ttl_secs: rule.max_ttl_secs,
        created_at: format_timestamp(rule.created_at.into_option()),
    }
}

pub(crate) async fn load_page_data(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<OrgCachePageData, ConnectError> {
    let rpc = client(state, cookie);
    let config_resp = rpc
        .get_cache_config(GetCacheConfigRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let rules_resp = rpc
        .list_cache_oidc_rules(ListCacheOidcRulesRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(OrgCachePageData {
        config: config_from_proto(config_resp.config.into_option()),
        usage: usage_from_proto(config_resp.usage.into_option()),
        oidc_rules: rules_resp.rules.into_iter().map(rule_from_proto).collect(),
    })
}

pub(crate) async fn update_config(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    enabled: bool,
    quota_bytes: i64,
    protected_reserve_pct: i32,
    default_ttl_days: i32,
) -> Result<OrgCacheConfigData, ConnectError> {
    let resp = client(state, cookie)
        .update_cache_config(UpdateCacheConfigRequest {
            org_id: org_id.to_owned(),
            enabled: Some(enabled),
            quota_bytes: Some(quota_bytes),
            protected_reserve_pct: Some(protected_reserve_pct),
            default_ttl_days: Some(default_ttl_days),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(config_from_proto(resp.config.into_option()))
}

pub(crate) async fn create_oidc_rule(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    params: CreateOidcRuleParams,
) -> Result<OrgCacheOidcRuleRow, ConnectError> {
    let resp = client(state, cookie)
        .create_cache_oidc_rule(CreateCacheOidcRuleRequest {
            org_id: org_id.to_owned(),
            priority: params.priority,
            name: params.name,
            issuer: params.issuer,
            match_claims: params.match_claims.into_iter().collect(),
            read_scopes: params.read_scopes,
            write_scope_template: params.write_scope_template,
            allowed_protocols: params.allowed_protocols,
            max_ttl_secs: params.max_ttl_secs,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(resp
        .rule
        .into_option()
        .map(rule_from_proto)
        .unwrap_or(OrgCacheOidcRuleRow {
            id: String::new(),
            priority: 0,
            name: String::new(),
            issuer: String::new(),
            match_claims_summary: String::new(),
            read_scopes: String::new(),
            write_scope_template: String::new(),
            allowed_protocols: String::new(),
            max_ttl_secs: 0,
            created_at: String::new(),
        }))
}

pub(crate) async fn delete_oidc_rule(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    rule_id: &str,
) -> Result<bool, ConnectError> {
    let resp = client(state, cookie)
        .delete_cache_oidc_rule(DeleteCacheOidcRuleRequest {
            org_id: org_id.to_owned(),
            rule_id: rule_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(resp.deleted)
}

pub(crate) async fn purge_scope(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    scope: &str,
    prefix: &str,
) -> Result<OrgCachePurgeOutcome, ConnectError> {
    let resp = client(state, cookie)
        .purge_cache_scope(PurgeCacheScopeRequest {
            org_id: org_id.to_owned(),
            scope: scope.to_owned(),
            prefix: prefix.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(OrgCachePurgeOutcome {
        deleted_objects: resp.deleted_objects,
        policy_version: resp.policy_version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_byte_sizes_cleanly() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1 KiB");
        assert_eq!(format_bytes(1_536), "1.5 KiB");
        assert_eq!(format_bytes(25 * BYTES_PER_GIB), "25 GiB");
        assert_eq!(format_bytes(15_247_133_901), "14.2 GiB");
    }

    #[test]
    fn formats_overage_rate_from_nano_eur() {
        let mut usage = OrgCacheUsageData {
            overage_rate_nano_eur_per_gib_hour: 100_000,
            ..Default::default()
        };
        assert_eq!(usage.overage_rate_text().as_deref(), Some("€0.0001"));

        usage.overage_rate_nano_eur_per_gib_hour = 50_000;
        assert_eq!(usage.overage_rate_text().as_deref(), Some("€0.00005"));

        usage.overage_rate_nano_eur_per_gib_hour = 0;
        assert_eq!(usage.overage_rate_text(), None);
    }
}
