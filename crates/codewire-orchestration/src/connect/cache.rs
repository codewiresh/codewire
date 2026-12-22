//! Connect-RPC adapter for `CacheService` (docs/dev/BUILD-CACHE.md, #5935).

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa_types::Timestamp;
use codewire_proto::codewire::v1::{
    CacheOidcRule, CacheOrgConfig, CacheService, CacheUsageSummary, CreateCacheOidcRuleRequest,
    CreateCacheOidcRuleResponse, DeleteCacheOidcRuleRequest, DeleteCacheOidcRuleResponse,
    GetCacheConfigRequest, GetCacheConfigResponse, ListCacheOidcRulesRequest,
    ListCacheOidcRulesResponse, PurgeCacheScopeRequest, PurgeCacheScopeResponse,
    UpdateCacheConfigRequest, UpdateCacheConfigResponse,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::api::cache::{
    CacheOidcRuleRow, CacheOrgConfigRow, CacheUsageSummaryData, CreateCacheOidcRuleInput,
    UpdateCacheConfigInput, create_cache_oidc_rule, delete_cache_oidc_rule, get_cache_config,
    get_cache_usage_summary, list_cache_oidc_rules, purge_cache_scope, update_cache_config,
};

pub fn router(pool: PgPool, cache_index_pool: Option<PgPool>) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(CacheConnectService {
        pool,
        cache_index_pool,
    }))
}

struct CacheConnectService {
    pool: PgPool,
    cache_index_pool: Option<PgPool>,
}

fn timestamp(at: OffsetDateTime) -> Timestamp {
    Timestamp {
        seconds: at.unix_timestamp(),
        nanos: i32::try_from(at.nanosecond()).unwrap_or(0),
        ..Default::default()
    }
}

fn proto_config(row: CacheOrgConfigRow) -> CacheOrgConfig {
    CacheOrgConfig {
        org_id: row.org_id,
        enabled: row.enabled,
        quota_bytes: row.quota_bytes,
        protected_reserve_pct: row.protected_reserve_pct,
        default_ttl_days: row.default_ttl_days,
        policy_version: row.policy_version,
        updated_at: Some(timestamp(row.updated_at)).into(),
        ..Default::default()
    }
}

fn proto_rule(row: CacheOidcRuleRow) -> CacheOidcRule {
    CacheOidcRule {
        id: row.id,
        org_id: row.org_id,
        priority: row.priority,
        name: row.name,
        issuer: row.issuer,
        match_claims: row.match_claims.0.into_iter().collect(),
        read_scopes: row.read_scopes,
        write_scope_template: row.write_scope_template.unwrap_or_default(),
        allowed_protocols: row.allowed_protocols,
        max_ttl_secs: row.max_ttl_secs,
        created_by: row.created_by,
        created_at: Some(timestamp(row.created_at)).into(),
        ..Default::default()
    }
}

fn proto_usage(data: CacheUsageSummaryData) -> CacheUsageSummary {
    CacheUsageSummary {
        active_bytes: data.active_bytes,
        included_bytes: data.included_bytes,
        overage_bytes: data.overage_bytes,
        overage_rate_nano_eur_per_gib_hour: data.overage_rate_nano_eur_per_gib_hour,
        plan_key: data.plan_key,
        rate_card: data.rate_card,
        has_usage_sample: data.has_usage_sample,
        last_sampled_at: data.last_sampled_at.map(timestamp).into(),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl CacheService for CacheConnectService {
    async fn get_cache_config(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetCacheConfigRequest>,
    ) -> ServiceResult<GetCacheConfigResponse> {
        let user = auth_user(&ctx)?.clone();
        let org_id = request.view().org_id;
        let config = get_cache_config(&self.pool, &user, org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let usage = get_cache_usage_summary(&self.pool, &user, org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetCacheConfigResponse {
            config: Some(proto_config(config)).into(),
            usage: Some(proto_usage(usage)).into(),
            ..Default::default()
        })
    }

    async fn update_cache_config(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateCacheConfigRequest>,
    ) -> ServiceResult<UpdateCacheConfigResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.to_owned_message();
        let config = update_cache_config(
            &self.pool,
            &user,
            &req.org_id,
            UpdateCacheConfigInput {
                enabled: req.enabled,
                quota_bytes: req.quota_bytes,
                protected_reserve_pct: req.protected_reserve_pct,
                default_ttl_days: req.default_ttl_days,
            },
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UpdateCacheConfigResponse {
            config: Some(proto_config(config)).into(),
            ..Default::default()
        })
    }

    async fn create_cache_oidc_rule(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateCacheOidcRuleRequest>,
    ) -> ServiceResult<CreateCacheOidcRuleResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.to_owned_message();
        let match_claims: BTreeMap<String, String> = req.match_claims.into_iter().collect();
        let rule = create_cache_oidc_rule(
            &self.pool,
            &user,
            &req.org_id,
            CreateCacheOidcRuleInput {
                priority: req.priority,
                name: req.name,
                issuer: req.issuer,
                match_claims,
                read_scopes: req.read_scopes,
                write_scope_template: (!req.write_scope_template.is_empty())
                    .then_some(req.write_scope_template),
                allowed_protocols: req.allowed_protocols,
                max_ttl_secs: req.max_ttl_secs,
            },
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CreateCacheOidcRuleResponse {
            rule: Some(proto_rule(rule)).into(),
            ..Default::default()
        })
    }

    async fn list_cache_oidc_rules(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListCacheOidcRulesRequest>,
    ) -> ServiceResult<ListCacheOidcRulesResponse> {
        let user = auth_user(&ctx)?.clone();
        let org_id = request.view().org_id;
        let rules = list_cache_oidc_rules(&self.pool, &user, org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListCacheOidcRulesResponse {
            rules: rules.into_iter().map(proto_rule).collect(),
            ..Default::default()
        })
    }

    async fn delete_cache_oidc_rule(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteCacheOidcRuleRequest>,
    ) -> ServiceResult<DeleteCacheOidcRuleResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        let deleted = delete_cache_oidc_rule(&self.pool, &user, req.org_id, req.rule_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(DeleteCacheOidcRuleResponse {
            deleted,
            ..Default::default()
        })
    }

    async fn purge_cache_scope(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, PurgeCacheScopeRequest>,
    ) -> ServiceResult<PurgeCacheScopeResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        let result = purge_cache_scope(
            &self.pool,
            self.cache_index_pool.as_ref(),
            &user,
            req.org_id,
            req.scope,
            req.prefix,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(PurgeCacheScopeResponse {
            deleted_objects: result.deleted_objects,
            policy_version: result.policy_version,
            ..Default::default()
        })
    }
}
