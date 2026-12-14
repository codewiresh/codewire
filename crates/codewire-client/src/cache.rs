//! Authenticated Connect-RPC methods for `CacheService` (codewire#5935).

use codewire_proto::codewire::v1::{
    CacheServiceClient, CreateCacheOidcRuleRequest, CreateCacheOidcRuleResponse,
    DeleteCacheOidcRuleRequest, DeleteCacheOidcRuleResponse, GetCacheConfigRequest,
    GetCacheConfigResponse, ListCacheOidcRulesRequest, ListCacheOidcRulesResponse,
    PurgeCacheScopeRequest, PurgeCacheScopeResponse, UpdateCacheConfigRequest,
    UpdateCacheConfigResponse,
};

use crate::*;

impl CodewireClient {
    fn cache_service_client(
        &self,
    ) -> Result<CacheServiceClient<ReqwestConnectTransport>, ClientError> {
        Ok(CacheServiceClient::new(
            self.transport(),
            self.config().connect_config()?,
        ))
    }

    pub async fn get_cache_config(
        &self,
        request: GetCacheConfigRequest,
    ) -> Result<GetCacheConfigResponse, ClientError> {
        self.cache_service_client()?
            .get_cache_config_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn update_cache_config(
        &self,
        request: UpdateCacheConfigRequest,
    ) -> Result<UpdateCacheConfigResponse, ClientError> {
        self.cache_service_client()?
            .update_cache_config_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn create_cache_oidc_rule(
        &self,
        request: CreateCacheOidcRuleRequest,
    ) -> Result<CreateCacheOidcRuleResponse, ClientError> {
        self.cache_service_client()?
            .create_cache_oidc_rule_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_cache_oidc_rules(
        &self,
        request: ListCacheOidcRulesRequest,
    ) -> Result<ListCacheOidcRulesResponse, ClientError> {
        self.cache_service_client()?
            .list_cache_oidc_rules_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn delete_cache_oidc_rule(
        &self,
        request: DeleteCacheOidcRuleRequest,
    ) -> Result<DeleteCacheOidcRuleResponse, ClientError> {
        self.cache_service_client()?
            .delete_cache_oidc_rule_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn purge_cache_scope(
        &self,
        request: PurgeCacheScopeRequest,
    ) -> Result<PurgeCacheScopeResponse, ClientError> {
        self.cache_service_client()?
            .purge_cache_scope_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }
}
