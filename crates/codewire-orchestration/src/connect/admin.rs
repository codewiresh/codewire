//! Connect-RPC adapter for global administrator reads and the audited
//! organization environment-quota, rate card and credit writes.
//!
//! This module maps [`crate::api::admin`] core functions to protobuf and
//! renders Connect errors.

use std::sync::Arc;

use buffa_types::{Duration, Struct, Timestamp, Value};
use codewire_admin_proto::codewire::admin::v1::{
    AbuseSignalItem as ProtoAbuseSignalItem, AdjustOrganizationCreditRequest,
    AdjustOrganizationCreditResponse, AdminNestedKvmAccessRequest, AdminService,
    AdminSuspendOrganizationRequest, AdminSuspendOrganizationResponse,
    AdminUnsuspendOrganizationRequest, AdminUnsuspendOrganizationResponse,
    ApproveNestedKvmAccessRequestRequest, ApproveNestedKvmAccessRequestResponse,
    AuditLogEntry as ProtoAuditLogEntry, ClearGlobalRateLimitRequest, ClearGlobalRateLimitResponse,
    ClearOrgRateLimitOverrideRequest, ClearOrgRateLimitOverrideResponse,
    ClearOrganizationEnvironmentQuotaRequest, ClearOrganizationEnvironmentQuotaResponse,
    ClearUserRateLimitOverrideRequest, ClearUserRateLimitOverrideResponse,
    CompleteNodeMaintenanceRequest, CompleteNodeMaintenanceResponse,
    CreditLedgerEntry as ProtoCreditLedgerEntry, DenyNestedKvmAccessRequestRequest,
    DenyNestedKvmAccessRequestResponse, EnvironmentLifecycleJournalEntry,
    EnvironmentQuota as ProtoEnvironmentQuota, EnvironmentStartupTiming,
    FeedbackEntry as ProtoFeedbackEntry, FeedbackSender, GetClusterCapacityRequest,
    GetClusterCapacityResponse, GetDefaultEnvironmentQuotaRequest,
    GetDefaultEnvironmentQuotaResponse, GetEnvironmentStartupSummaryRequest,
    GetEnvironmentStartupSummaryResponse, GetEnvironmentStartupTimingsRequest,
    GetEnvironmentStartupTimingsResponse, GetMetalVmTelemetryRequest, GetMetalVmTelemetryResponse,
    GetNodeMaintenanceStatusRequest, GetNodeMaintenanceStatusResponse,
    GetOrganizationEnvironmentQuotaRequest, GetOrganizationEnvironmentQuotaResponse,
    GetOrganizationOverviewRequest, GetOrganizationOverviewResponse, GetRateLimitsRequest,
    GetRateLimitsResponse, GetStatsRequest, GetStatsResponse, ListAuditLogsRequest,
    ListAuditLogsResponse, ListEnvironmentLifecycleJournalRequest,
    ListEnvironmentLifecycleJournalResponse, ListFeedbackRequest, ListFeedbackResponse,
    ListNestedKvmAccessRequestsRequest, ListNestedKvmAccessRequestsResponse,
    ListOrganizationSandboxCountsRequest, ListOrganizationSandboxCountsResponse,
    ListOrganizationsRequest, ListOrganizationsResponse, ListStandardRuntimeOrganizationsRequest,
    ListStandardRuntimeOrganizationsResponse, MigrateEnvironmentRequest,
    MigrateEnvironmentResponse, NodeCapacity, NodeMaintenanceRun as ProtoNodeMaintenanceRun,
    NodeMaintenanceSandbox as ProtoNodeMaintenanceSandbox, NodeReservedCapacity, NodeUsedCapacity,
    Organization as ProtoOrganization, OrganizationAbuseSignals as ProtoOrganizationAbuseSignals,
    OrganizationApiKey as ProtoOrganizationApiKey, OrganizationBilling as ProtoOrganizationBilling,
    OrganizationEnvironmentUsage as ProtoOrganizationEnvironmentUsage,
    OrganizationMember as ProtoOrganizationMember,
    OrganizationSandboxCounts as ProtoOrganizationSandboxCounts,
    OrganizationSubscription as ProtoOrganizationSubscription, PrepareNodeMaintenanceRequest,
    PrepareNodeMaintenanceResponse, QuarantineMetalVmRequest, QuarantineMetalVmResponse,
    RevokeOrganizationNestedKvmAccessRequest, RevokeOrganizationNestedKvmAccessResponse,
    SandboxCounts as ProtoSandboxCounts, SetDefaultEnvironmentQuotaRequest,
    SetDefaultEnvironmentQuotaResponse, SetGlobalRateLimitRequest, SetGlobalRateLimitResponse,
    SetOrgRateLimitOverrideRequest, SetOrgRateLimitOverrideResponse,
    SetOrganizationAgentChatRequest, SetOrganizationAgentChatResponse,
    SetOrganizationArtifactsRequest, SetOrganizationArtifactsResponse,
    SetOrganizationAssistantChannelsRequest, SetOrganizationAssistantChannelsResponse,
    SetOrganizationAutomationsRequest, SetOrganizationAutomationsResponse,
    SetOrganizationBillingPlanRequest, SetOrganizationBillingPlanResponse,
    SetOrganizationDedicatedCpuRequest, SetOrganizationDedicatedCpuResponse,
    SetOrganizationEnvironmentQuotaRequest, SetOrganizationEnvironmentQuotaResponse,
    SetOrganizationGvisorEnvironmentsRequest, SetOrganizationGvisorEnvironmentsResponse,
    SetOrganizationMeshInboxRequest, SetOrganizationMeshInboxResponse,
    SetOrganizationNestedKvmRequest, SetOrganizationNestedKvmResponse,
    SetOrganizationOtelExportRequest, SetOrganizationOtelExportResponse,
    SetOrganizationRateCardRequest, SetOrganizationRateCardResponse, SetOrganizationRexHubRequest,
    SetOrganizationRexHubResponse, SetOrganizationStandardRuntimeRequest,
    SetOrganizationStandardRuntimeResponse, SetOrganizationTailscaleRequest,
    SetOrganizationTailscaleResponse, SetOrganizationUsageDiscountRequest,
    SetOrganizationUsageDiscountResponse, SetUserRateLimitOverrideRequest,
    SetUserRateLimitOverrideResponse, ShapeFit,
    StandardRuntimeOrganization as ProtoStandardRuntimeOrganization, StartupPhaseSummary,
    SuspendAccountRequest, SuspendAccountResponse, ThrottleMetalVmRequest, ThrottleMetalVmResponse,
    UnquarantineMetalVmRequest, UnquarantineMetalVmResponse, UnsuspendAccountRequest,
    UnsuspendAccountResponse,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};

use crate::api::ApiState;
use crate::api::admin::{
    self, AdminEnvironmentLifecycleJournalEntry, AdminEnvironmentQuota,
    AdminEnvironmentStartupPhaseSummary, AdminEnvironmentStartupTiming,
    AdminEnvironmentStartupTimings, AdminOrg, AdminOrganizationEnvironmentQuota,
    AdminOrganizationOverview, AuditLogEntry, ListAuditLogsParams,
};
use crate::api::feedback;

/// Full Connect-RPC paths for node-maintenance lifecycle operations (#7927).
/// Only these three AdminService methods accept a Kubernetes `TokenRequest`
/// ServiceAccount JWT when `CODEWIRE_NODE_MAINTENANCE_SA` is configured.
pub const NODE_MAINTENANCE_METHODS: &[&str] = &[
    "/codewire.admin.v1.AdminService/PrepareNodeMaintenance",
    "/codewire.admin.v1.AdminService/GetNodeMaintenanceStatus",
    "/codewire.admin.v1.AdminService/CompleteNodeMaintenance",
];

/// Registers the thirteen AdminService reads, the three audited quota writes and
/// the audited rate card, dedicated CPU, standard runtime and credit writes on
/// their generated Connect routes.
pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(AdminConnectService { state }))
}

struct AdminConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl AdminService for AdminConnectService {
    async fn get_stats(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, GetStatsRequest>,
    ) -> ServiceResult<GetStatsResponse> {
        let stats = admin::get_admin_stats_core(&self.state)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetStatsResponse {
            total_environments: stats.total_environments,
            active_environments: stats.active_environments,
            monthly_cpu_hours: stats.monthly_cpu_hours,
            monthly_memory_gb_hours: stats.monthly_memory_gb_hours,
            monthly_usage_nano_eur: stats.monthly_usage_nano_eur,
            ..Default::default()
        })
    }

    async fn list_organizations(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, ListOrganizationsRequest>,
    ) -> ServiceResult<ListOrganizationsResponse> {
        let organizations = admin::list_admin_organizations_core(&self.state)
            .await
            .and_then(|organizations| {
                organizations
                    .into_iter()
                    .map(proto_organization)
                    .collect::<AppResult<Vec<_>>>()
            })
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListOrganizationsResponse {
            organizations,
            ..Default::default()
        })
    }

    async fn list_organization_sandbox_counts(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, ListOrganizationSandboxCountsRequest>,
    ) -> ServiceResult<ListOrganizationSandboxCountsResponse> {
        let counts = admin::sandbox_counts::list_organization_sandbox_counts_core(&self.state.pool)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(proto_organization_sandbox_counts(counts))
    }

    async fn list_audit_logs(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListAuditLogsRequest>,
    ) -> ServiceResult<ListAuditLogsResponse> {
        let request = request.view();
        let entries = admin::list_audit_logs_core(
            &self.state,
            ListAuditLogsParams {
                limit: if request.limit == 0 {
                    admin::default_limit()
                } else {
                    i64::from(request.limit)
                },
                offset: i64::from(request.offset),
                action: (!request.action.is_empty()).then(|| request.action.to_owned()),
                severity: (!request.severity.is_empty()).then(|| request.severity.to_owned()),
            },
        )
        .await
        .and_then(|entries| {
            entries
                .into_iter()
                .map(proto_audit_log)
                .collect::<AppResult<Vec<_>>>()
        })
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListAuditLogsResponse {
            audit_logs: entries,
            ..Default::default()
        })
    }

    async fn list_feedback(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListFeedbackRequest>,
    ) -> ServiceResult<ListFeedbackResponse> {
        let request = request.view();
        let limit = if request.limit == 0 {
            feedback::DEFAULT_LIST_LIMIT
        } else {
            i64::from(request.limit)
        };
        let sender = match request.sender.as_known() {
            Some(FeedbackSender::FEEDBACK_SENDER_SIGNED_IN) => feedback::SenderFilter::SignedIn,
            Some(FeedbackSender::FEEDBACK_SENDER_ANONYMOUS) => feedback::SenderFilter::Anonymous,
            _ => feedback::SenderFilter::All,
        };
        let page = feedback::list_feedback(&self.state.pool, limit, request.page_token, sender)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListFeedbackResponse {
            feedback: page.feedback.into_iter().map(proto_feedback).collect(),
            next_page_token: page.next_page_token,
            ..Default::default()
        })
    }

    async fn list_environment_lifecycle_journal(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListEnvironmentLifecycleJournalRequest>,
    ) -> ServiceResult<ListEnvironmentLifecycleJournalResponse> {
        let request = request.view();
        let limit = if request.limit == 0 {
            admin::default_journal_limit()
        } else {
            i64::from(request.limit)
        };
        let entries = admin::list_admin_environment_lifecycle_journal_core(
            &self.state,
            request.environment_id,
            limit,
        )
        .await
        .and_then(|entries| {
            entries
                .into_iter()
                .map(proto_lifecycle_entry)
                .collect::<AppResult<Vec<_>>>()
        })
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListEnvironmentLifecycleJournalResponse {
            entries,
            ..Default::default()
        })
    }

    async fn get_environment_startup_summary(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetEnvironmentStartupSummaryRequest>,
    ) -> ServiceResult<GetEnvironmentStartupSummaryResponse> {
        let window = request
            .view()
            .window
            .as_option()
            .map(|window| (window.seconds, window.nanos));
        let window_minutes =
            request_window_minutes(window).map_err(|error| rpc_app_error(&error, &ctx))?;
        let summary =
            admin::get_admin_environment_startup_summary_core(&self.state, window_minutes)
                .await
                .and_then(proto_startup_summary)
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(summary)
    }

    async fn get_environment_startup_timings(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetEnvironmentStartupTimingsRequest>,
    ) -> ServiceResult<GetEnvironmentStartupTimingsResponse> {
        let timings = admin::get_admin_environment_startup_timings_core(
            &self.state,
            request.view().environment_id,
        )
        .await
        .and_then(proto_startup_timings)
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(timings)
    }
    async fn get_organization_environment_quota(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetOrganizationEnvironmentQuotaRequest>,
    ) -> ServiceResult<GetOrganizationEnvironmentQuotaResponse> {
        let organization_id = required_organization_id(request.view().organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let quota =
            admin::get_organization_environment_quota_core(&self.state.pool, organization_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(proto_organization_quota(quota))
    }

    async fn get_default_environment_quota(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, GetDefaultEnvironmentQuotaRequest>,
    ) -> ServiceResult<GetDefaultEnvironmentQuotaResponse> {
        let (quota, stored) = admin::get_default_environment_quota_core(&self.state.pool)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetDefaultEnvironmentQuotaResponse {
            quota: Some(proto_environment_quota(quota)).into(),
            stored,
            ..Default::default()
        })
    }

    async fn set_default_environment_quota(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetDefaultEnvironmentQuotaRequest>,
    ) -> ServiceResult<SetDefaultEnvironmentQuotaResponse> {
        let actor = auth_user(&ctx)?.clone();
        let quota = required_quota(request.view().quota.as_option().map(|quota| {
            (
                quota.max_concurrent_environments,
                quota.max_concurrent_sandbox,
                quota.max_cpu_millicores,
                quota.max_memory_mb,
            )
        }))
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let quota =
            admin::set_default_environment_quota_core(&self.state.pool, &actor.user_id, quota)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetDefaultEnvironmentQuotaResponse {
            quota: Some(proto_environment_quota(quota)).into(),
            ..Default::default()
        })
    }

    async fn get_organization_overview(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetOrganizationOverviewRequest>,
    ) -> ServiceResult<GetOrganizationOverviewResponse> {
        let organization_id = required_organization_id(request.view().organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let overview = admin::get_organization_overview_core(&self.state.pool, organization_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(proto_organization_overview(overview))
    }

    async fn set_organization_environment_quota(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationEnvironmentQuotaRequest>,
    ) -> ServiceResult<SetOrganizationEnvironmentQuotaResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let quota = required_quota(request.quota.as_option().map(|quota| {
            (
                quota.max_concurrent_environments,
                quota.max_concurrent_sandbox,
                quota.max_cpu_millicores,
                quota.max_memory_mb,
            )
        }))
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let quota = admin::set_organization_environment_quota_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            quota,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationEnvironmentQuotaResponse {
            organization_id: organization_id.to_owned(),
            quota: Some(proto_environment_quota(quota)).into(),
            ..Default::default()
        })
    }

    async fn clear_organization_environment_quota(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ClearOrganizationEnvironmentQuotaRequest>,
    ) -> ServiceResult<ClearOrganizationEnvironmentQuotaResponse> {
        let actor = auth_user(&ctx)?.clone();
        let organization_id = required_organization_id(request.view().organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let cleared = admin::clear_organization_environment_quota_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ClearOrganizationEnvironmentQuotaResponse {
            organization_id: organization_id.to_owned(),
            cleared,
            ..Default::default()
        })
    }

    async fn set_organization_rate_card(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationRateCardRequest>,
    ) -> ServiceResult<SetOrganizationRateCardResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let change = admin::credit::set_organization_rate_card_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.rate_card.trim(),
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationRateCardResponse {
            organization_id: organization_id.to_owned(),
            rate_card: change.rate_card,
            previous_rate_card: change.previous,
            ..Default::default()
        })
    }

    async fn set_organization_usage_discount(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationUsageDiscountRequest>,
    ) -> ServiceResult<SetOrganizationUsageDiscountResponse> {
        let actor = auth_user(&ctx)?.clone();
        if let Err(error) = actor.require_global_admin() {
            return Err(rpc_app_error(&error, &ctx));
        }
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let change = admin::credit::set_organization_usage_discount_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.discount_bps,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationUsageDiscountResponse {
            organization_id: organization_id.to_owned(),
            discount_bps: change.discount_bps,
            previous_discount_bps: change.previous,
            ..Default::default()
        })
    }

    async fn set_organization_billing_plan(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationBillingPlanRequest>,
    ) -> ServiceResult<SetOrganizationBillingPlanResponse> {
        let actor = auth_user(&ctx)?.clone();
        if let Err(error) = actor.require_global_admin() {
            return Err(rpc_app_error(&error, &ctx));
        }
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let change = admin::credit::set_organization_billing_plan_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.plan.trim(),
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationBillingPlanResponse {
            organization_id: organization_id.to_owned(),
            plan: change.plan,
            previous_plan: change.previous,
            ..Default::default()
        })
    }

    async fn get_cluster_capacity(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, GetClusterCapacityRequest>,
    ) -> ServiceResult<GetClusterCapacityResponse> {
        let capacity = admin::capacity::cluster_capacity_core(&self.state)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(proto_cluster_capacity(capacity))
    }

    async fn set_organization_dedicated_cpu(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationDedicatedCpuRequest>,
    ) -> ServiceResult<SetOrganizationDedicatedCpuResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_dedicated_cpu_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.dedicated_cpu,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationDedicatedCpuResponse {
            organization_id: organization_id.to_owned(),
            dedicated_cpu: request.dedicated_cpu,
            previous_dedicated_cpu: previous,
            ..Default::default()
        })
    }

    async fn set_organization_agent_chat(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationAgentChatRequest>,
    ) -> ServiceResult<SetOrganizationAgentChatResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_agent_chat_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.agent_chat,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationAgentChatResponse {
            organization_id: organization_id.to_owned(),
            agent_chat: request.agent_chat,
            previous_agent_chat: previous,
            ..Default::default()
        })
    }

    async fn set_organization_automations(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationAutomationsRequest>,
    ) -> ServiceResult<SetOrganizationAutomationsResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_automations_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.automations,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationAutomationsResponse {
            organization_id: organization_id.to_owned(),
            automations: request.automations,
            previous_automations: previous,
            ..Default::default()
        })
    }

    async fn set_organization_gvisor_environments(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationGvisorEnvironmentsRequest>,
    ) -> ServiceResult<SetOrganizationGvisorEnvironmentsResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_gvisor_environments_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.gvisor_environments,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationGvisorEnvironmentsResponse {
            organization_id: organization_id.to_owned(),
            gvisor_environments: request.gvisor_environments,
            previous_gvisor_environments: previous,
            ..Default::default()
        })
    }

    async fn set_organization_assistant_channels(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationAssistantChannelsRequest>,
    ) -> ServiceResult<SetOrganizationAssistantChannelsResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_assistant_channels_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.assistant_channels,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationAssistantChannelsResponse {
            organization_id: organization_id.to_owned(),
            assistant_channels: request.assistant_channels,
            previous_assistant_channels: previous,
            ..Default::default()
        })
    }

    async fn set_organization_tailscale(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationTailscaleRequest>,
    ) -> ServiceResult<SetOrganizationTailscaleResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let _organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        Err(rpc_app_error(
            &admin::set_organization_tailscale_retired(&actor),
            &ctx,
        ))
    }

    async fn set_organization_artifacts(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationArtifactsRequest>,
    ) -> ServiceResult<SetOrganizationArtifactsResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_artifacts_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.artifacts,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationArtifactsResponse {
            organization_id: organization_id.to_owned(),
            artifacts: request.artifacts,
            previous_artifacts: previous,
            ..Default::default()
        })
    }

    async fn set_organization_rex_hub(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationRexHubRequest>,
    ) -> ServiceResult<SetOrganizationRexHubResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_rex_hub_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.rex_hub,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationRexHubResponse {
            organization_id: organization_id.to_owned(),
            rex_hub: request.rex_hub,
            previous_rex_hub: previous,
            ..Default::default()
        })
    }

    async fn set_organization_mesh_inbox(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationMeshInboxRequest>,
    ) -> ServiceResult<SetOrganizationMeshInboxResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_mesh_inbox_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.mesh_inbox,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationMeshInboxResponse {
            organization_id: organization_id.to_owned(),
            mesh_inbox: request.mesh_inbox,
            previous_mesh_inbox: previous,
            ..Default::default()
        })
    }

    async fn set_organization_otel_export(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationOtelExportRequest>,
    ) -> ServiceResult<SetOrganizationOtelExportResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_otel_export_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.otel_export,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationOtelExportResponse {
            organization_id: organization_id.to_owned(),
            otel_export: request.otel_export,
            previous_otel_export: previous,
            ..Default::default()
        })
    }

    async fn set_organization_nested_kvm(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationNestedKvmRequest>,
    ) -> ServiceResult<SetOrganizationNestedKvmResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::set_organization_nested_kvm_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.nested_kvm,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationNestedKvmResponse {
            organization_id: organization_id.to_owned(),
            nested_kvm: request.nested_kvm,
            previous_nested_kvm: previous,
            ..Default::default()
        })
    }

    async fn list_nested_kvm_access_requests(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListNestedKvmAccessRequestsRequest>,
    ) -> ServiceResult<ListNestedKvmAccessRequestsResponse> {
        let _actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let requests = admin::list_nested_kvm_access_requests_core(
            &self.state.pool,
            Some(request.status),
            Some(request.organization_id),
            request.limit,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?
        .into_iter()
        .map(proto_admin_nested_kvm_request)
        .collect::<AppResult<Vec<_>>>()
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListNestedKvmAccessRequestsResponse {
            requests,
            ..Default::default()
        })
    }

    async fn approve_nested_kvm_access_request(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ApproveNestedKvmAccessRequestRequest>,
    ) -> ServiceResult<ApproveNestedKvmAccessRequestResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let request_id = request.request_id.trim();
        if request_id.is_empty() {
            return Err(rpc_app_error(
                &AppError::BadRequest("request_id is required".into()),
                &ctx,
            ));
        }
        let record = admin::approve_nested_kvm_access_request_core(
            &self.state.pool,
            &actor.user_id,
            request_id,
            request.review_note,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ApproveNestedKvmAccessRequestResponse {
            request: Some(
                proto_admin_nested_kvm_request(record)
                    .map_err(|error| rpc_app_error(&error, &ctx))?,
            )
            .into(),
            ..Default::default()
        })
    }

    async fn deny_nested_kvm_access_request(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DenyNestedKvmAccessRequestRequest>,
    ) -> ServiceResult<DenyNestedKvmAccessRequestResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let request_id = request.request_id.trim();
        if request_id.is_empty() {
            return Err(rpc_app_error(
                &AppError::BadRequest("request_id is required".into()),
                &ctx,
            ));
        }
        let record = admin::deny_nested_kvm_access_request_core(
            &self.state.pool,
            &actor.user_id,
            request_id,
            request.review_note,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(DenyNestedKvmAccessRequestResponse {
            request: Some(
                proto_admin_nested_kvm_request(record)
                    .map_err(|error| rpc_app_error(&error, &ctx))?,
            )
            .into(),
            ..Default::default()
        })
    }

    async fn revoke_organization_nested_kvm_access(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RevokeOrganizationNestedKvmAccessRequest>,
    ) -> ServiceResult<RevokeOrganizationNestedKvmAccessResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let previous = admin::revoke_organization_nested_kvm_access_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.review_note,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(RevokeOrganizationNestedKvmAccessResponse {
            organization_id: organization_id.to_owned(),
            previous_nested_kvm: previous,
            ..Default::default()
        })
    }

    async fn list_standard_runtime_organizations(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, ListStandardRuntimeOrganizationsRequest>,
    ) -> ServiceResult<ListStandardRuntimeOrganizationsResponse> {
        let actor = auth_user(&ctx)?.clone();
        let organizations = crate::sandbox::standard_move::list_core(
            &self.state.pool,
            &self.state.sandbox_cfg,
            &actor,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListStandardRuntimeOrganizationsResponse {
            organizations: organizations
                .into_iter()
                .map(|organization| ProtoStandardRuntimeOrganization {
                    organization_id: organization.organization_id,
                    slug: organization.slug,
                    name: organization.name,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })
    }

    async fn set_organization_standard_runtime(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationStandardRuntimeRequest>,
    ) -> ServiceResult<SetOrganizationStandardRuntimeResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let _organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        Err(rpc_app_error(
            &crate::sandbox::standard_move::set_retired(&actor),
            &ctx,
        ))
    }

    async fn adjust_organization_credit(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AdjustOrganizationCreditRequest>,
    ) -> ServiceResult<AdjustOrganizationCreditResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let adjustment = admin::credit::adjust_organization_credit_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.amount_nano_eur,
            request.reason,
            request.idempotency_key,
            request.confirmed_balance_nano_eur,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(AdjustOrganizationCreditResponse {
            organization_id: organization_id.to_owned(),
            balance_nano_eur: adjustment.balance_nano_eur,
            applied: adjustment.applied,
            ..Default::default()
        })
    }

    async fn suspend_account(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SuspendAccountRequest>,
    ) -> ServiceResult<SuspendAccountResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let account_id = required_id("/account_id", request.account_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let suspension = admin::suspension::suspend_account_core(
            &self.state.pool,
            &actor.user_id,
            account_id,
            request.reason,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        if suspension.ports_restricted > 0 || !suspension.suspended_organizations.is_empty() {
            self.state.preview_upstream.clear_target_cache();
            crate::api::live::notify_preview_targets_cleared(&self.state.pool).await;
        }
        connectrpc::Response::ok(SuspendAccountResponse {
            account_id: account_id.to_owned(),
            suspended_organization_ids: suspension.suspended_organizations,
            shared_organization_ids: suspension.shared_organizations,
            ports_restricted: suspension.ports_restricted,
            created_environment_ids: suspension.created_environments,
            ..Default::default()
        })
    }

    async fn unsuspend_account(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UnsuspendAccountRequest>,
    ) -> ServiceResult<UnsuspendAccountResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let account_id = required_id("/account_id", request.account_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let unsuspension =
            admin::suspension::unsuspend_account_core(&self.state.pool, &actor.user_id, account_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UnsuspendAccountResponse {
            account_id: account_id.to_owned(),
            unsuspended_organization_ids: unsuspension.unsuspended_organizations,
            ..Default::default()
        })
    }

    async fn admin_suspend_organization(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AdminSuspendOrganizationRequest>,
    ) -> ServiceResult<AdminSuspendOrganizationResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let suspension = admin::suspension::suspend_organization_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
            request.reason,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        self.state.preview_upstream.clear_target_cache();
        crate::api::live::notify_preview_targets_cleared(&self.state.pool).await;
        connectrpc::Response::ok(AdminSuspendOrganizationResponse {
            organization_id: organization_id.to_owned(),
            stopped_environment_ids: suspension.stopped_environments,
            ports_restricted: suspension.ports_restricted,
            suspended_at: Some(proto_offset_timestamp(suspension.suspended_at)).into(),
            ..Default::default()
        })
    }

    async fn admin_unsuspend_organization(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AdminUnsuspendOrganizationRequest>,
    ) -> ServiceResult<AdminUnsuspendOrganizationResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let organization_id = required_organization_id(request.organization_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        admin::suspension::unsuspend_organization_core(
            &self.state.pool,
            &actor.user_id,
            organization_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(AdminUnsuspendOrganizationResponse {
            organization_id: organization_id.to_owned(),
            ..Default::default()
        })
    }

    async fn prepare_node_maintenance(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, PrepareNodeMaintenanceRequest>,
    ) -> ServiceResult<PrepareNodeMaintenanceResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let run = admin::node_maintenance::prepare_node_maintenance_core(
            &self.state,
            &actor.user_id,
            request.node_name,
            request.estimated_minutes,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(PrepareNodeMaintenanceResponse {
            run: Some(proto_node_maintenance_run(run)).into(),
            ..Default::default()
        })
    }

    async fn get_node_maintenance_status(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetNodeMaintenanceStatusRequest>,
    ) -> ServiceResult<GetNodeMaintenanceStatusResponse> {
        let request = request.view();
        let run =
            admin::node_maintenance::get_node_maintenance_status_core(&self.state, request.run_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetNodeMaintenanceStatusResponse {
            run: Some(proto_node_maintenance_run(run)).into(),
            ..Default::default()
        })
    }

    async fn complete_node_maintenance(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CompleteNodeMaintenanceRequest>,
    ) -> ServiceResult<CompleteNodeMaintenanceResponse> {
        let request = request.view();
        let run =
            admin::node_maintenance::complete_node_maintenance_core(&self.state, request.run_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CompleteNodeMaintenanceResponse {
            run: Some(proto_node_maintenance_run(run)).into(),
            ..Default::default()
        })
    }

    async fn migrate_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, MigrateEnvironmentRequest>,
    ) -> ServiceResult<MigrateEnvironmentResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let view = admin::migrate::migrate_environment_core(
            &self.state,
            &actor.user_id,
            request.environment_id,
            request.target_node,
            request.sync_timeout_seconds,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(MigrateEnvironmentResponse {
            workflow_id: view.workflow_id,
            environment_id: view.environment_id,
            target_node: view.target_node,
            status: view.status.to_owned(),
            ..Default::default()
        })
    }

    async fn get_rate_limits(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetRateLimitsRequest>,
    ) -> ServiceResult<GetRateLimitsResponse> {
        let request = request.view();
        let overview = admin::rate_limits::get_rate_limits_core(
            &self.state.pool,
            request.user_query,
            request.org_query,
            request.active_window_limit,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(super::admin_rate_limits::proto_rate_limits_overview(
            overview,
        ))
    }

    async fn set_global_rate_limit(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetGlobalRateLimitRequest>,
    ) -> ServiceResult<SetGlobalRateLimitResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let limit = admin::rate_limits::set_global_rate_limit_core(
            &self.state.pool,
            &actor.user_id,
            request.name,
            request.max_requests,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetGlobalRateLimitResponse {
            limit: Some(super::admin_rate_limits::proto_global_rate_limit(limit)).into(),
            ..Default::default()
        })
    }

    async fn clear_global_rate_limit(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ClearGlobalRateLimitRequest>,
    ) -> ServiceResult<ClearGlobalRateLimitResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let cleared = admin::rate_limits::clear_global_rate_limit_core(
            &self.state.pool,
            &actor.user_id,
            request.name,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ClearGlobalRateLimitResponse {
            name: request.name.trim().to_owned(),
            cleared,
            ..Default::default()
        })
    }

    async fn set_user_rate_limit_override(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetUserRateLimitOverrideRequest>,
    ) -> ServiceResult<SetUserRateLimitOverrideResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let user_id = required_id("/user_id", request.user_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let user_override = admin::rate_limits::set_user_rate_limit_override_core(
            &self.state.pool,
            &actor.user_id,
            user_id,
            request.name,
            request.max_requests,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetUserRateLimitOverrideResponse {
            user_override: Some(super::admin_rate_limits::proto_user_override(user_override))
                .into(),
            ..Default::default()
        })
    }

    async fn clear_user_rate_limit_override(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ClearUserRateLimitOverrideRequest>,
    ) -> ServiceResult<ClearUserRateLimitOverrideResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let user_id = required_id("/user_id", request.user_id)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let cleared = admin::rate_limits::clear_user_rate_limit_override_core(
            &self.state.pool,
            &actor.user_id,
            user_id,
            request.name,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ClearUserRateLimitOverrideResponse {
            user_id: user_id.to_owned(),
            name: request.name.trim().to_owned(),
            cleared,
            ..Default::default()
        })
    }

    async fn set_org_rate_limit_override(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrgRateLimitOverrideRequest>,
    ) -> ServiceResult<SetOrgRateLimitOverrideResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let org_id =
            required_id("/org_id", request.org_id).map_err(|error| rpc_app_error(&error, &ctx))?;
        let org_override = admin::rate_limits::set_org_rate_limit_override_core(
            &self.state.pool,
            &actor.user_id,
            org_id,
            request.name,
            request.max_requests,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrgRateLimitOverrideResponse {
            org_override: Some(super::admin_rate_limits::proto_org_override(org_override)).into(),
            ..Default::default()
        })
    }

    async fn clear_org_rate_limit_override(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ClearOrgRateLimitOverrideRequest>,
    ) -> ServiceResult<ClearOrgRateLimitOverrideResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let org_id =
            required_id("/org_id", request.org_id).map_err(|error| rpc_app_error(&error, &ctx))?;
        let cleared = admin::rate_limits::clear_org_rate_limit_override_core(
            &self.state.pool,
            &actor.user_id,
            org_id,
            request.name,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ClearOrgRateLimitOverrideResponse {
            org_id: org_id.to_owned(),
            name: request.name.trim().to_owned(),
            cleared,
            ..Default::default()
        })
    }

    async fn get_metal_vm_telemetry(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetMetalVmTelemetryRequest>,
    ) -> ServiceResult<GetMetalVmTelemetryResponse> {
        let _actor = require_global_admin_actor(&ctx)?;
        let request = request.view();
        let view =
            admin::containment::get_metal_vm_telemetry_core(&self.state, request.environment_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        let snap = view.snapshot;
        let collected_at = Timestamp::from_unix(
            snap.collected_at.unix_timestamp(),
            snap.collected_at.nanosecond() as i32,
        );
        connectrpc::Response::ok(GetMetalVmTelemetryResponse {
            vm_id: snap.vm_id,
            environment_id: snap.environment_id,
            organization_id: snap.organization_id,
            node_name: snap.node_name,
            phase: snap.phase.as_str().to_owned(),
            confidential: snap.confidential,
            collected_at: Some(collected_at).into(),
            cpu_quota_us: snap.cpu_quota_us,
            cpu_period_us: snap.cpu_period_us,
            baseline_cpu_quota_us: snap.baseline_cpu_quota_us,
            memory_max_bytes: snap.memory_max_bytes,
            cpu_usage_usec: snap.cgroup.cpu.usage_usec,
            cpu_throttled_usec: snap.cgroup.cpu.throttled_usec,
            memory_current_bytes: snap.cgroup.memory_current_bytes,
            pids_current: u64::from(snap.cgroup.pids_current),
            psi_cpu_some_avg10: snap.cgroup.cpu_pressure.some.avg10,
            psi_memory_some_avg10: snap.cgroup.memory_pressure.some.avg10,
            psi_io_some_avg10: snap.cgroup.io_pressure.some.avg10,
            net_rx_bytes: snap.counters.net_rx_bytes,
            net_tx_bytes: snap.counters.net_tx_bytes,
            block_read_bytes: snap.counters.block_read_bytes,
            block_write_bytes: snap.counters.block_write_bytes,
            tap_drops_total: snap.tap_drops_total,
            throttled: snap.throttled,
            throttled_cpu_percent: snap.throttled_cpu_percent.map(u32::from),
            quarantined: snap.quarantined,
            anti_abuse_mode: admin::containment::abuse_policy_mode_label(view.anti_abuse_mode)
                .to_owned(),
            abuse_score: view.verdict.score,
            throttle_threshold: view.verdict.throttle_threshold,
            quarantine_threshold: view.verdict.quarantine_threshold,
            abuse_reasons: view
                .verdict
                .reasons
                .into_iter()
                .map(|r| admin::containment::abuse_reason_label(r).to_owned())
                .collect(),
            recommended_action: admin::containment::containment_action_label(
                view.verdict.recommended_action,
            )
            .to_owned(),
            effective_action: admin::containment::containment_action_label(
                view.verdict.effective_action,
            )
            .to_owned(),
            organization_abuse: view.organization_abuse.map(proto_abuse_signals).into(),
            ..Default::default()
        })
    }

    async fn throttle_metal_vm(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ThrottleMetalVmRequest>,
    ) -> ServiceResult<ThrottleMetalVmResponse> {
        let actor = require_global_admin_actor(&ctx)?;
        let request = request.view();
        let (environment_id, response) = admin::containment::throttle_metal_vm_core(
            &self.state,
            &actor.user_id,
            request.environment_id,
            request.cpu_quota_percent,
            request.reason,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ThrottleMetalVmResponse {
            vm_id: response.vm_id,
            environment_id,
            cpu_quota_us: response.cpu_quota_us,
            cpu_period_us: response.cpu_period_us,
            baseline_cpu_quota_us: response.baseline_cpu_quota_us,
            cpu_quota_percent: u32::from(response.cpu_quota_percent),
            throttled: response.throttled,
            reason: response.reason.unwrap_or_default(),
            ..Default::default()
        })
    }

    async fn quarantine_metal_vm(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, QuarantineMetalVmRequest>,
    ) -> ServiceResult<QuarantineMetalVmResponse> {
        let actor = require_global_admin_actor(&ctx)?;
        let request = request.view();
        let (environment_id, response) = admin::containment::quarantine_metal_vm_core(
            &self.state,
            &actor.user_id,
            request.environment_id,
            request.pause_vm,
            request.lock_tap,
            request.capture_forensic_snapshot,
            request.snapshot_id,
            request.reason,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(QuarantineMetalVmResponse {
            vm_id: response.vm_id,
            environment_id,
            phase: response.phase.as_str().to_owned(),
            paused: response.paused,
            tap_locked: response.tap_locked,
            forensic_snapshot_id: response.forensic_snapshot_id.unwrap_or_default(),
            quarantined: response.quarantined,
            reason: response.reason.unwrap_or_default(),
            ..Default::default()
        })
    }

    async fn unquarantine_metal_vm(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UnquarantineMetalVmRequest>,
    ) -> ServiceResult<UnquarantineMetalVmResponse> {
        let actor = require_global_admin_actor(&ctx)?;
        let request = request.view();
        let (environment_id, response) = admin::containment::unquarantine_metal_vm_core(
            &self.state,
            &actor.user_id,
            request.environment_id,
            request.resume_vm,
            request.unlock_tap,
            request.reason,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UnquarantineMetalVmResponse {
            vm_id: response.vm_id,
            environment_id,
            phase: response.phase.as_str().to_owned(),
            paused: response.paused,
            tap_locked: response.tap_locked,
            quarantined: response.quarantined,
            reason: response.reason.unwrap_or_default(),
            ..Default::default()
        })
    }
}

fn require_global_admin_actor(
    ctx: &RequestContext,
) -> Result<codewire_server_core::auth::AuthUser, connectrpc::ConnectError> {
    let actor = auth_user(ctx)?.clone();
    if !actor.is_admin || actor.via_api_key {
        return Err(rpc_app_error(&AppError::Forbidden, ctx));
    }
    Ok(actor)
}

fn proto_node_maintenance_run(
    run: admin::node_maintenance::NodeMaintenanceRunView,
) -> ProtoNodeMaintenanceRun {
    ProtoNodeMaintenanceRun {
        run_id: run.run_id.to_string(),
        node_name: run.node_name,
        state: run.state.as_str().to_owned(),
        estimated_minutes: run.estimated_minutes,
        created_at: Some(Timestamp {
            seconds: run.created_at.unix_timestamp(),
            nanos: i32::try_from(run.created_at.nanosecond()).unwrap_or(0),
            ..Default::default()
        })
        .into(),
        completed_at: run
            .completed_at
            .map(|at| Timestamp {
                seconds: at.unix_timestamp(),
                nanos: i32::try_from(at.nanosecond()).unwrap_or(0),
                ..Default::default()
            })
            .into(),
        sandboxes: run
            .sandboxes
            .into_iter()
            .map(|s| ProtoNodeMaintenanceSandbox {
                environment_id: s.environment_id,
                organization_id: s.organization_id,
                environment_name: s.environment_name,
                runtime_profile: s.runtime_profile,
                action: s.action.as_str().to_owned(),
                phase: s.phase.as_str().to_owned(),
                error_message: s.error_message,
                target_node: s.target_node.unwrap_or_default(),
                ..Default::default()
            })
            .collect(),
        remaining_node_pods: run.remaining_node_pods,
        remaining_warm_pool_pods: run.remaining_warm_pool_pods,
        ..Default::default()
    }
}

fn required_organization_id(value: &str) -> AppResult<&str> {
    required_id("/organization_id", value)
}

fn required_id<'a>(path: &'static str, value: &'a str) -> AppResult<&'a str> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: path.into(),
                message: "must not be empty".into(),
            }],
        });
    }
    Ok(value)
}

/// The request's four limits, as (environments, sandboxes, CPU millicores,
/// memory MiB); a request without a quota is refused.
fn required_quota(quota: Option<(i32, i32, i32, i32)>) -> AppResult<AdminEnvironmentQuota> {
    quota
        .map(
            |(environments, sandbox, cpu, memory)| AdminEnvironmentQuota {
                max_concurrent_environments: environments,
                max_concurrent_sandbox: sandbox,
                max_cpu_millicores: cpu,
                max_memory_mb: memory,
            },
        )
        .ok_or_else(|| AppError::Validation {
            errors: vec![ValidationIssue {
                path: "/quota".into(),
                message: "must be set".into(),
            }],
        })
}

fn proto_environment_quota(value: AdminEnvironmentQuota) -> ProtoEnvironmentQuota {
    ProtoEnvironmentQuota {
        max_concurrent_environments: value.max_concurrent_environments,
        max_concurrent_sandbox: value.max_concurrent_sandbox,
        max_cpu_millicores: value.max_cpu_millicores,
        max_memory_mb: value.max_memory_mb,
        ..Default::default()
    }
}

fn proto_organization(value: AdminOrg) -> AppResult<ProtoOrganization> {
    Ok(ProtoOrganization {
        id: value.id,
        name: value.name,
        slug: value.slug,
        created_at: Some(proto_timestamp(&value.created_at)?).into(),
        billing_plan: value.billing_plan,
        billing_status: value.billing_status,
        dedicated_cpu: value.dedicated_cpu,
        agent_chat: value.agent_chat,
        automations: value.automations,
        gvisor_environments: value.gvisor_environments,
        assistant_channels: value.assistant_channels,
        tailscale: value.tailscale,
        artifacts: value.artifacts,
        rex_hub: value.rex_hub,
        mesh_inbox: value.mesh_inbox,
        otel_export: value.otel_export,
        has_payment_method: value.has_payment_method,
        credit_balance_nano_eur: value.credit_balance_nano_eur,
        usage_discount_bps: value.usage_discount_bps,
        suspended_at: value.suspended_at.map(proto_offset_timestamp).into(),
        suspended_reason: value.suspended_reason,
        suspended_by: value.suspended_by,
        abuse_score: value.abuse_score,
        abuse_level: value.abuse_level.to_owned(),
        nested_kvm: value.nested_kvm,
        ..Default::default()
    })
}

fn proto_admin_nested_kvm_request(
    value: admin::NestedKvmAccessRequestRecord,
) -> AppResult<AdminNestedKvmAccessRequest> {
    Ok(AdminNestedKvmAccessRequest {
        id: value.id,
        organization_id: value.organization_id,
        organization_name: value.organization_name,
        organization_slug: value.organization_slug,
        requester_user_id: value.requester_user_id,
        requester_email: value.requester_email,
        reason: value.reason,
        status: value.status,
        reviewer_user_id: value.reviewer_user_id,
        review_note: value.review_note,
        created_at: Some(proto_timestamp(&value.created_at)?).into(),
        reviewed_at: value
            .reviewed_at
            .as_deref()
            .map(proto_timestamp)
            .transpose()?
            .into(),
        updated_at: Some(proto_timestamp(&value.updated_at)?).into(),
        organization_nested_kvm_enabled: value.organization_nested_kvm_enabled,
        ..Default::default()
    })
}

fn proto_offset_timestamp(value: time::OffsetDateTime) -> Timestamp {
    Timestamp::from_unix(
        value.unix_timestamp(),
        i32::try_from(value.nanosecond()).unwrap_or(0),
    )
}

fn proto_abuse_signals(
    value: admin::abuse::OrganizationAbuseSignals,
) -> ProtoOrganizationAbuseSignals {
    ProtoOrganizationAbuseSignals {
        score: value.score,
        level: value.level.as_str().to_owned(),
        egress_refusals_24h: value.egress_refusals_24h,
        anti_abuse_signals_24h: value.anti_abuse_signals_24h,
        rate_limit_bursts_24h: value.rate_limit_bursts_24h,
        failed_sandboxes_24h: value.failed_sandboxes_24h,
        signals: value
            .signals
            .into_iter()
            .map(|item| ProtoAbuseSignalItem {
                code: item.code.to_owned(),
                label: item.label.to_owned(),
                severity: item.severity.to_owned(),
                count: item.count,
                detail: item.detail,
                ..Default::default()
            })
            .collect(),
        evaluated_at: Some(proto_offset_timestamp(value.evaluated_at)).into(),
        ..Default::default()
    }
}

fn proto_sandbox_counts(counts: admin::sandbox_counts::SandboxCounts) -> ProtoSandboxCounts {
    ProtoSandboxCounts {
        created: counts.created,
        running: counts.running,
        stopped: counts.stopped,
        failed: counts.failed,
        deleted: counts.deleted,
        ..Default::default()
    }
}

fn proto_organization_sandbox_counts(
    counts: admin::sandbox_counts::AdminSandboxCounts,
) -> ListOrganizationSandboxCountsResponse {
    ListOrganizationSandboxCountsResponse {
        organizations: counts
            .organizations
            .into_iter()
            .map(|organization| ProtoOrganizationSandboxCounts {
                organization_id: organization.organization_id,
                counts: Some(proto_sandbox_counts(organization.counts)).into(),
                last_created_at: organization
                    .last_created_at
                    .map(proto_naive_timestamp)
                    .into(),
                ..Default::default()
            })
            .collect(),
        totals: Some(proto_sandbox_counts(counts.totals)).into(),
        ..Default::default()
    }
}

fn proto_organization_quota(
    quota: AdminOrganizationEnvironmentQuota,
) -> GetOrganizationEnvironmentQuotaResponse {
    GetOrganizationEnvironmentQuotaResponse {
        organization_id: quota.organization_id,
        explicit: quota.explicit.map(proto_environment_quota).into(),
        effective: Some(proto_environment_quota(quota.effective)).into(),
        ..Default::default()
    }
}

/// Database timestamps are UTC without a zone.
fn proto_cluster_capacity(
    capacity: admin::capacity::ClusterCapacity,
) -> GetClusterCapacityResponse {
    GetClusterCapacityResponse {
        nodes: capacity
            .nodes
            .into_iter()
            .map(|node| NodeCapacity {
                name: node.name,
                schedulable: node.schedulable,
                allocatable_cpu_millicores: node.allocatable_cpu_millicores,
                allocatable_memory_bytes: node.allocatable_memory_bytes,
                allocatable_pods: node.allocatable_pods,
                reserved: node
                    .reserved
                    .map(|reserved| NodeReservedCapacity {
                        cpu_millicores: reserved.cpu_millicores,
                        memory_bytes: reserved.memory_bytes,
                        pods: reserved.pods,
                        read_at: Some(Timestamp::from_unix(reserved.unix_seconds, 0)).into(),
                        ..Default::default()
                    })
                    .into(),
                used: node
                    .used
                    .map(|used| NodeUsedCapacity {
                        cpu_millicores: used.cpu_millicores,
                        memory_bytes: used.memory_bytes,
                        read_at: Some(Timestamp::from_unix(used.unix_seconds, 0)).into(),
                        ..Default::default()
                    })
                    .into(),
                sandboxes: node.sandboxes,
                idle_warm_members: node.idle_warm_members,
                fits: node
                    .fits
                    .into_iter()
                    .map(|fit| ShapeFit {
                        shape: fit.shape.to_owned(),
                        more: fit.more,
                        limit: fit.limit.to_owned(),
                        ..Default::default()
                    })
                    .collect(),
                telemetry: node
                    .telemetry
                    .map(
                        |t| codewire_admin_proto::codewire::admin::v1::NodeHealthTelemetry {
                            psi_cpu_waiting_pct: t.psi_cpu_waiting_pct,
                            psi_memory_waiting_pct: t.psi_memory_waiting_pct,
                            psi_io_waiting_pct: t.psi_io_waiting_pct,
                            nvme_disk_used_pct: t.nvme_disk_used_pct,
                            nvme_io_mbps: t.nvme_io_mbps,
                            nvme_queue_depth: t.nvme_queue_depth,
                            nvme_wear_pct: t.nvme_wear_pct,
                            ..Default::default()
                        },
                    )
                    .into(),
                capabilities: node.capabilities,
                ..Default::default()
            })
            .collect(),
        unplaced_sandboxes: capacity.unplaced_sandboxes,
        prometheus_configured: capacity.prometheus_configured,
        hibernated_sandboxes: capacity.hibernated_sandboxes,
        stopped_sandboxes: capacity.stopped_sandboxes,
        subsystems: capacity
            .subsystems
            .map(
                |s| codewire_admin_proto::codewire::admin::v1::FleetSubsystemHealth {
                    warm_pool_hit_rate_pct: s.warm_pool_hit_rate_pct,
                    warm_pool_controller_ready: s.warm_pool_controller_ready,
                    networkpolicy_canary_ready: s.networkpolicy_canary_ready,
                    networkpolicy_canary_desired: s.networkpolicy_canary_desired,
                    networkpolicy_canary_age_seconds: s.networkpolicy_canary_age_seconds,
                    sandbox_floor_canary_ready: s.sandbox_floor_canary_ready,
                    sandbox_floor_canary_total: s.sandbox_floor_canary_total,
                    cilium_drops_per_second: s.cilium_drops_per_second,
                    cilium_bpf_map_pressure_pct: s.cilium_bpf_map_pressure_pct,
                    tap_ebpf_drops_5m: s.tap_ebpf_drops_5m,
                    ..Default::default()
                },
            )
            .into(),
        ..Default::default()
    }
}

fn proto_naive_timestamp(value: time::PrimitiveDateTime) -> Timestamp {
    let value = value.assume_utc();
    Timestamp::from_unix(value.unix_timestamp(), value.nanosecond() as i32)
}

fn proto_organization_overview(
    value: AdminOrganizationOverview,
) -> GetOrganizationOverviewResponse {
    GetOrganizationOverviewResponse {
        organization: Some(ProtoOrganization {
            id: value.id,
            name: value.name,
            slug: value.slug,
            created_at: value.created_at.map(proto_naive_timestamp).into(),
            billing_plan: value.billing.billing_plan.clone(),
            billing_status: value.billing.billing_status.clone(),
            dedicated_cpu: value.dedicated_cpu,
            agent_chat: value.agent_chat,
            automations: value.automations,
            gvisor_environments: value.gvisor_environments,
            assistant_channels: value.assistant_channels,
            tailscale: value.tailscale,
            artifacts: value.artifacts,
            rex_hub: value.rex_hub,
            mesh_inbox: value.mesh_inbox,
            otel_export: value.otel_export,
            has_payment_method: value.has_payment_method,
            credit_balance_nano_eur: value.credit.balance_nano_eur,
            usage_discount_bps: value.credit.usage_discount_bps,
            suspended_at: value.suspended_at.map(proto_offset_timestamp).into(),
            suspended_reason: value.suspended_reason,
            suspended_by: value.suspended_by,
            abuse_score: value.abuse_signals.score,
            abuse_level: value.abuse_signals.level.as_str().to_owned(),
            nested_kvm: value.nested_kvm,
            ..Default::default()
        })
        .into(),
        members: value
            .members
            .into_iter()
            .map(|member| ProtoOrganizationMember {
                user_id: member.user_id,
                email: member.email,
                role: member.role,
                joined_at: member.joined_at.map(proto_naive_timestamp).into(),
                ..Default::default()
            })
            .collect(),
        billing: Some(ProtoOrganizationBilling {
            billing_plan: value.billing.billing_plan,
            billing_status: value.billing.billing_status,
            billing_exempt: value.billing.billing_exempt,
            effective_plan: value.billing.effective_plan,
            subscriptions: value
                .billing
                .subscriptions
                .into_iter()
                .map(|subscription| ProtoOrganizationSubscription {
                    kind: subscription.kind.to_owned(),
                    plan: subscription.plan,
                    status: subscription.status,
                    updated_at: subscription.updated_at.map(proto_naive_timestamp).into(),
                    ..Default::default()
                })
                .collect(),
            rate_card: value.credit.rate_card,
            credit_balance_nano_eur: value.credit.balance_nano_eur,
            auto_top_up_enabled: value.credit.auto_top_up_enabled,
            auto_top_up_cents: value.credit.auto_top_up_cents,
            has_active_stripe_subscription: value.billing.has_active_stripe_subscription,
            usage_discount_bps: value.credit.usage_discount_bps,
            recent_credit: value
                .credit
                .recent
                .into_iter()
                .map(|entry| ProtoCreditLedgerEntry {
                    kind: entry.kind,
                    amount_nano_eur: entry.amount_nano_eur,
                    created_at: Some(proto_naive_timestamp(
                        codewire_orchestration_core::time_util::to_primitive_utc(entry.created_at),
                    ))
                    .into(),
                    reason: entry.reason,
                    actor_user_id: entry.actor_user_id,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })
        .into(),
        quota: Some(proto_organization_quota(value.quota)).into(),
        usage: Some(ProtoOrganizationEnvironmentUsage {
            active_environments: value.usage.active_environments,
            active_sandboxes: value.usage.active_sandboxes,
            cpu_millicores: value.usage.cpu_millicores,
            memory_mb: value.usage.memory_mb,
            ..Default::default()
        })
        .into(),
        api_keys: value
            .api_keys
            .into_iter()
            .map(|key| ProtoOrganizationApiKey {
                name: key.name,
                created_at: key.created_at.map(proto_naive_timestamp).into(),
                last_used_at: key.last_used_at.map(proto_naive_timestamp).into(),
                disabled: key.disabled,
                expires_at: key.expires_at.map(proto_naive_timestamp).into(),
                ..Default::default()
            })
            .collect(),
        abuse_signals: Some(proto_abuse_signals(value.abuse_signals)).into(),
        ..Default::default()
    }
}

fn proto_feedback(value: feedback::FeedbackRow) -> ProtoFeedbackEntry {
    ProtoFeedbackEntry {
        id: value.id,
        created_at: Some(Timestamp::from_unix(
            value.created_at.unix_timestamp(),
            value.created_at.nanosecond() as i32,
        ))
        .into(),
        user_id: value.user_id,
        user_email: value.user_email,
        organization_id: value.organization_id,
        organization_name: value.organization_name,
        message: value.message,
        cli_version: value.cli_version,
        os: value.os,
        arch: value.arch,
        placement: value.placement.unwrap_or_default(),
        environment_id: value.environment_id,
        ..Default::default()
    }
}

fn proto_audit_log(value: AuditLogEntry) -> AppResult<ProtoAuditLogEntry> {
    Ok(ProtoAuditLogEntry {
        id: value.id,
        timestamp: Some(proto_timestamp(&value.timestamp)?).into(),
        action: value.action,
        user_id: value.user_id,
        user_email: value.user_email,
        ip_address: value.ip_address,
        user_agent: value.user_agent,
        metadata: value
            .metadata
            .filter(|metadata| !metadata.is_null())
            .map(proto_struct)
            .transpose()?
            .into(),
        severity: value.severity,
        ..Default::default()
    })
}

fn proto_lifecycle_entry(
    value: AdminEnvironmentLifecycleJournalEntry,
) -> AppResult<EnvironmentLifecycleJournalEntry> {
    Ok(EnvironmentLifecycleJournalEntry {
        id: value.id,
        environment_id: value.environment_id,
        kind: value.kind,
        actor: value.actor,
        phase: value.phase,
        status: value.status,
        from_state: value.from_state,
        to_state: value.to_state,
        checkpoint: value.checkpoint,
        reason: value.reason,
        metadata: Some(proto_value(value.metadata)?).into(),
        created_at: Some(proto_timestamp(&value.created_at)?).into(),
        ..Default::default()
    })
}

fn proto_startup_summary(
    value: admin::AdminEnvironmentStartupSummary,
) -> AppResult<GetEnvironmentStartupSummaryResponse> {
    let phase_durations = value
        .phase_durations
        .into_iter()
        .map(proto_phase_summary)
        .collect();
    Ok(GetEnvironmentStartupSummaryResponse {
        generated_at: Some(proto_timestamp(&value.generated_at)?).into(),
        window: Some(Duration::from_secs(i64::from(value.window_minutes) * 60)).into(),
        starting_backlog_count: value.starting_backlog_count,
        starting_backlog_over_5m_count: value.starting_backlog_over_5m_count,
        starting_backlog_over_10m_count: value.starting_backlog_over_10m_count,
        running_without_access_ready_count: value.running_without_access_ready_count,
        phase_durations,
        ..Default::default()
    })
}

fn proto_phase_summary(value: AdminEnvironmentStartupPhaseSummary) -> StartupPhaseSummary {
    StartupPhaseSummary {
        phase: value.phase,
        sample_count: value.sample_count,
        p50: value.p50_ms.map(Duration::from_millis).into(),
        p95: value.p95_ms.map(Duration::from_millis).into(),
        ..Default::default()
    }
}

fn proto_startup_timings(
    value: AdminEnvironmentStartupTimings,
) -> AppResult<GetEnvironmentStartupTimingsResponse> {
    let timings = value
        .timings
        .into_iter()
        .map(proto_startup_timing)
        .collect::<AppResult<Vec<_>>>()?;
    Ok(GetEnvironmentStartupTimingsResponse {
        environment_id: value.environment_id,
        created_at: Some(proto_timestamp(&value.created_at)?).into(),
        timings,
        ..Default::default()
    })
}

fn proto_startup_timing(
    value: AdminEnvironmentStartupTiming,
) -> AppResult<EnvironmentStartupTiming> {
    Ok(EnvironmentStartupTiming {
        phase: value.phase,
        status: value.status,
        message: value.message,
        duration: value.duration_ms.map(Duration::from_millis).into(),
        metadata: Some(proto_value(value.metadata)?).into(),
        created_at: Some(proto_timestamp(&value.created_at)?).into(),
        ..Default::default()
    })
}

fn request_window_minutes(window: Option<(i64, i32)>) -> AppResult<i32> {
    let Some((seconds, nanos)) = window else {
        return Ok(admin::default_startup_window_minutes());
    };
    if nanos != 0 || seconds % 60 != 0 {
        return Err(AppError::BadRequest(
            "window must be a whole number of minutes".into(),
        ));
    }
    i32::try_from(seconds / 60)
        .map_err(|_| AppError::BadRequest("window is outside the supported range".into()))
}

fn proto_timestamp(value: &str) -> AppResult<Timestamp> {
    let value =
        codewire_orchestration_core::time_util::parse_rfc3339_utc(value).map_err(|error| {
            tracing::error!(%error, value, "admin: map timestamp into protobuf");
            AppError::InternalMsg("failed to map admin timestamp".into())
        })?;
    Ok(Timestamp::from_unix(
        value.unix_timestamp(),
        value.nanosecond() as i32,
    ))
}

fn proto_struct(value: serde_json::Value) -> AppResult<Struct> {
    serde_json::from_value(value).map_err(|error| {
        tracing::error!(%error, "admin: map JSON object into protobuf Struct");
        AppError::InternalMsg("failed to map admin metadata".into())
    })
}

fn proto_value(value: serde_json::Value) -> AppResult<Value> {
    serde_json::from_value(value).map_err(|error| {
        tracing::error!(%error, "admin: map JSON value into protobuf Value");
        AppError::InternalMsg("failed to map admin metadata".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_window_defaults_and_requires_whole_minutes() {
        assert_eq!(request_window_minutes(None).unwrap(), 240);
        assert_eq!(request_window_minutes(Some((300, 0))).unwrap(), 5);

        for invalid in [(61, 0), (60, 1)] {
            assert!(matches!(
                request_window_minutes(Some(invalid)),
                Err(AppError::BadRequest(_))
            ));
        }
    }

    #[test]
    fn metadata_mappings_preserve_objects_arrays_and_null() {
        let object = proto_struct(serde_json::json!({"attempt": 1})).unwrap();
        assert_eq!(
            serde_json::to_value(object).unwrap(),
            serde_json::json!({"attempt": 1.0})
        );

        for (value, expected) in [
            (serde_json::Value::Null, serde_json::Value::Null),
            (
                serde_json::json!([1, "two"]),
                serde_json::json!([1.0, "two"]),
            ),
        ] {
            let mapped = proto_value(value).unwrap();
            assert_eq!(serde_json::to_value(mapped).unwrap(), expected);
        }
    }

    #[test]
    fn audit_log_json_null_metadata_is_unset() {
        let audit_log = proto_audit_log(AuditLogEntry {
            id: "audit_null_metadata".into(),
            timestamp: "2026-07-23T10:00:00Z".into(),
            action: "contract.admin.null-metadata".into(),
            user_id: None,
            user_email: None,
            ip_address: None,
            user_agent: None,
            metadata: Some(serde_json::Value::Null),
            severity: "info".into(),
        })
        .unwrap();

        assert!(audit_log.metadata.as_option().is_none());
    }

    #[test]
    fn organization_overview_preserves_tailscale_flag() {
        for enabled in [false, true] {
            let response = proto_organization_overview(AdminOrganizationOverview {
                id: "org-1".into(),
                name: "Example".into(),
                slug: "example".into(),
                created_at: None,
                dedicated_cpu: false,
                agent_chat: true,
                automations: false,
                gvisor_environments: false,
                assistant_channels: false,
                tailscale: enabled,
                artifacts: enabled,
                rex_hub: enabled,
                mesh_inbox: enabled,
                otel_export: enabled,
                nested_kvm: false,
                has_payment_method: enabled,
                suspended_at: None,
                suspended_reason: None,
                suspended_by: None,
                members: Vec::new(),
                billing: admin::AdminOrganizationBilling {
                    billing_plan: "none".into(),
                    billing_status: "none".into(),
                    billing_exempt: false,
                    effective_plan: "none".into(),
                    subscriptions: Vec::new(),
                    has_active_stripe_subscription: false,
                },
                credit: admin::credit::AdminOrganizationCredit {
                    rate_card: "regular".into(),
                    usage_discount_bps: 0,
                    balance_nano_eur: if enabled { 25_000_000_000 } else { 0 },
                    auto_top_up_enabled: false,
                    auto_top_up_cents: 0,
                    recent: Vec::new(),
                },
                quota: admin::AdminOrganizationEnvironmentQuota {
                    organization_id: "org-1".into(),
                    explicit: None,
                    effective: admin::AdminEnvironmentQuota {
                        max_concurrent_environments: 1,
                        max_concurrent_sandbox: 1,
                        max_cpu_millicores: 1000,
                        max_memory_mb: 1024,
                    },
                },
                usage: admin::AdminOrganizationUsage {
                    active_environments: 0,
                    active_sandboxes: 0,
                    cpu_millicores: 0,
                    memory_mb: 0,
                },
                api_keys: Vec::new(),
                abuse_signals: admin::abuse::evaluate_abuse_signals(
                    admin::abuse::OrgAbuseCounts::default(),
                    time::OffsetDateTime::now_utc(),
                ),
            });
            let org = response
                .organization
                .as_option()
                .expect("overview response carries organization");
            assert_eq!(org.tailscale, enabled);
            assert_eq!(org.artifacts, enabled);
            assert_eq!(org.rex_hub, enabled);
            assert_eq!(org.mesh_inbox, enabled);
            assert_eq!(org.otel_export, enabled);
            assert_eq!(org.has_payment_method, enabled);
            assert_eq!(
                org.credit_balance_nano_eur,
                if enabled { 25_000_000_000 } else { 0 }
            );
        }
    }

    #[test]
    fn require_global_admin_actor_fails_closed_for_unauthenticated_non_admin_and_api_key() {
        use codewire_server_core::auth::AuthUser;
        use connectrpc::ErrorCode;

        // 1. Missing AuthUser extension -> Unauthenticated.
        let unauth_ctx = RequestContext::default();
        let err =
            require_global_admin_actor(&unauth_ctx).expect_err("missing AuthUser must fail closed");
        assert_eq!(err.code, ErrorCode::Unauthenticated);

        // 2. Non-admin session user -> PermissionDenied.
        let mut non_admin_ctx = RequestContext::default();
        non_admin_ctx.extensions_mut().insert(AuthUser {
            user_id: "user-regular".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        });
        let err = require_global_admin_actor(&non_admin_ctx)
            .expect_err("non-admin user must fail closed");
        assert_eq!(err.code, ErrorCode::PermissionDenied);

        // 3. Admin-owned API key -> PermissionDenied (org API keys cannot call AdminService).
        let mut api_key_ctx = RequestContext::default();
        api_key_ctx.extensions_mut().insert(AuthUser {
            user_id: "user-admin".into(),
            org_id: Some("org-1".into()),
            is_admin: true,
            via_api_key: true,
        });
        let err =
            require_global_admin_actor(&api_key_ctx).expect_err("API key caller must fail closed");
        assert_eq!(err.code, ErrorCode::PermissionDenied);

        // 4. Global admin session user -> Allowed.
        let mut admin_ctx = RequestContext::default();
        admin_ctx.extensions_mut().insert(AuthUser {
            user_id: "user-admin".into(),
            org_id: None,
            is_admin: true,
            via_api_key: false,
        });
        let actor = require_global_admin_actor(&admin_ctx).expect("global admin allowed");
        assert_eq!(actor.user_id, "user-admin");

        // 5. Containment/telemetry RPCs are never on the K8s SA maintenance allowlist.
        for path in [
            "/codewire.admin.v1.AdminService/GetMetalVmTelemetry",
            "/codewire.admin.v1.AdminService/ThrottleMetalVm",
            "/codewire.admin.v1.AdminService/QuarantineMetalVm",
            "/codewire.admin.v1.AdminService/UnquarantineMetalVm",
        ] {
            assert!(
                !NODE_MAINTENANCE_METHODS.contains(&path),
                "containment method {path} must not be on NODE_MAINTENANCE_METHODS"
            );
        }
    }
}
