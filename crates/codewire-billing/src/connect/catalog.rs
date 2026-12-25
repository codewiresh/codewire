//! Connect-RPC adapter for administrator billing-catalog operations.
//!
//! This module owns protobuf mapping and Connect error rendering for the
//! catalog and catalog-admin core operations.

use std::borrow::Cow;
use std::sync::Arc;

use buffa_types::{Struct, Timestamp};
use codewire_admin_proto::codewire::admin::v1::{
    BillingCatalogService, CatalogPlan as ProtoCatalogPlan, CatalogPrice as ProtoCatalogPrice,
    CatalogSetting as ProtoCatalogSetting, ConfidentialOrganization, CreatePlanRequest,
    CreatePlanResponse, CreatePriceRequest, CreatePriceResponse, GetCatalogRequest,
    GetCatalogResponse, GetOrganizationDefaultCardRequest, GetOrganizationDefaultCardResponse,
    ListConfidentialOrganizationsRequest, ListConfidentialOrganizationsResponse,
    ListPlanDefinitionsRequest, ListPlanDefinitionsResponse, ListRateCardsRequest,
    ListRateCardsResponse, ListSubscriptionMigrationsRequest, ListSubscriptionMigrationsResponse,
    ListSystemdOrganizationsRequest, ListSystemdOrganizationsResponse,
    MigrationRun as ProtoMigrationRun, MigrationSample as ProtoMigrationSample,
    OrganizationDefaultCard, PlanDefinition as ProtoPlanDefinition, PlanSpec as ProtoPlanSpec,
    PreviewSubscriptionMigrationRequest, PreviewSubscriptionMigrationResponse,
    RateCard as ProtoRateCard, RunSubscriptionMigrationRequest, RunSubscriptionMigrationResponse,
    SetOrganizationBillingExemptionRequest, SetOrganizationBillingExemptionResponse,
    SetOrganizationConfidentialEnvironmentsRequest,
    SetOrganizationConfidentialEnvironmentsResponse, SetOrganizationSystemdEnvironmentsRequest,
    SetOrganizationSystemdEnvironmentsResponse, SetPlanArchivedRequest, SetPlanArchivedResponse,
    SetPriceArchivedRequest, SetPriceArchivedResponse, SystemdOrganization,
    UpdatePlanDefinitionRequest, UpdatePlanDefinitionResponse, UpdatePlanRequest,
    UpdatePlanResponse, UpdatePriceRequest, UpdatePriceResponse, UpdateRateCardRequest,
    UpdateRateCardResponse, UpdateSettingRequest, UpdateSettingResponse,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};

use crate::catalog;
use crate::catalog_admin::{
    self, MigrationRunResponse, MigrationSample, PlanWriteBody, PreviewMigrationBody,
    RunMigrationBody,
};
use crate::routes::BillingState;

/// Registers every BillingCatalogService RPC on its generated Connect
/// routes. The billing binary mounts this router behind the global-admin auth
/// layer.
pub fn router(state: BillingState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(BillingCatalogConnectService { state }))
}

struct BillingCatalogConnectService {
    state: BillingState,
}

#[allow(refining_impl_trait)]
impl BillingCatalogService for BillingCatalogConnectService {
    async fn get_catalog(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, GetCatalogRequest>,
    ) -> ServiceResult<GetCatalogResponse> {
        let catalog = catalog::get_catalog_core(&self.state.pool)
            .await
            .and_then(proto_catalog)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(catalog)
    }

    async fn create_plan(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreatePlanRequest>,
    ) -> ServiceResult<CreatePlanResponse> {
        let request = request.to_owned_message();
        validate_required(&[
            (&request.resource_type, "/resource_type"),
            (&request.plan_key, "/plan_key"),
        ])
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let plan =
            plan_spec(request.plan.as_option()).map_err(|error| rpc_app_error(&error, &ctx))?;
        catalog_admin::create_plan_core(
            &self.state.pool,
            &request.resource_type,
            &request.plan_key,
            &plan,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CreatePlanResponse::default())
    }

    async fn update_plan(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdatePlanRequest>,
    ) -> ServiceResult<UpdatePlanResponse> {
        let request = request.to_owned_message();
        validate_required(&[
            (&request.resource_type, "/resource_type"),
            (&request.plan_key, "/plan_key"),
        ])
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let plan =
            plan_spec(request.plan.as_option()).map_err(|error| rpc_app_error(&error, &ctx))?;
        catalog_admin::update_plan_core(
            &self.state.pool,
            &request.resource_type,
            &request.plan_key,
            &plan,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UpdatePlanResponse::default())
    }

    async fn set_plan_archived(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetPlanArchivedRequest>,
    ) -> ServiceResult<SetPlanArchivedResponse> {
        let request = request.view();
        validate_required(&[
            (request.resource_type, "/resource_type"),
            (request.plan_key, "/plan_key"),
        ])
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        catalog_admin::set_plan_archived_core(
            &self.state.pool,
            request.resource_type,
            request.plan_key,
            request.archived,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetPlanArchivedResponse::default())
    }

    async fn create_price(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreatePriceRequest>,
    ) -> ServiceResult<CreatePriceResponse> {
        let request = request.view();
        validate_required(&[
            (request.resource_type, "/resource_type"),
            (request.plan_key, "/plan_key"),
            (request.stripe_mode, "/stripe_mode"),
            (request.price_kind, "/price_kind"),
            (request.stripe_price_id, "/stripe_price_id"),
        ])
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        catalog_admin::create_price_core(
            &self.state.pool,
            request.resource_type,
            request.plan_key,
            request.stripe_mode,
            request.price_kind,
            request.stripe_price_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CreatePriceResponse::default())
    }

    async fn update_price(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdatePriceRequest>,
    ) -> ServiceResult<UpdatePriceResponse> {
        let request = request.view();
        validate_required(&[
            (request.resource_type, "/resource_type"),
            (request.plan_key, "/plan_key"),
            (request.stripe_mode, "/stripe_mode"),
            (request.price_kind, "/price_kind"),
            (request.stripe_price_id, "/stripe_price_id"),
        ])
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        catalog_admin::update_price_core(
            &self.state.pool,
            request.resource_type,
            request.plan_key,
            request.stripe_mode,
            request.price_kind,
            request.stripe_price_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UpdatePriceResponse::default())
    }

    async fn set_price_archived(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetPriceArchivedRequest>,
    ) -> ServiceResult<SetPriceArchivedResponse> {
        let request = request.view();
        validate_required(&[
            (request.resource_type, "/resource_type"),
            (request.plan_key, "/plan_key"),
            (request.stripe_mode, "/stripe_mode"),
            (request.price_kind, "/price_kind"),
        ])
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        catalog_admin::set_price_archived_core(
            &self.state.pool,
            request.resource_type,
            request.plan_key,
            request.stripe_mode,
            request.price_kind,
            request.archived,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetPriceArchivedResponse::default())
    }

    async fn update_setting(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateSettingRequest>,
    ) -> ServiceResult<UpdateSettingResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        validate_required(&[(request.setting_key, "/setting_key")])
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        catalog_admin::update_setting_core(
            &self.state.pool,
            &actor.user_id,
            request.setting_key,
            request.int_value,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UpdateSettingResponse::default())
    }

    async fn preview_subscription_migration(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, PreviewSubscriptionMigrationRequest>,
    ) -> ServiceResult<PreviewSubscriptionMigrationResponse> {
        let request = request.view();
        validate_required(&[
            (request.resource_type, "/resource_type"),
            (request.source_plan_key, "/source_plan_key"),
            (request.target_plan_key, "/target_plan_key"),
        ])
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let preview = catalog_admin::preview_migration_core(
            &self.state,
            &PreviewMigrationBody {
                resource_type: request.resource_type.to_owned(),
                source_plan_key: request.source_plan_key.to_owned(),
                target_plan_key: request.target_plan_key.to_owned(),
                sample_limit: request.sample_limit,
            },
        )
        .await
        .and_then(proto_migration_preview)
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(preview)
    }

    async fn run_subscription_migration(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RunSubscriptionMigrationRequest>,
    ) -> ServiceResult<RunSubscriptionMigrationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        validate_required(&[
            (request.resource_type, "/resource_type"),
            (request.source_plan_key, "/source_plan_key"),
            (request.target_plan_key, "/target_plan_key"),
        ])
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let run = catalog_admin::run_migration_core(
            &self.state,
            &RunMigrationBody {
                resource_type: request.resource_type.to_owned(),
                source_plan_key: request.source_plan_key.to_owned(),
                target_plan_key: request.target_plan_key.to_owned(),
                proration_behavior: request.proration_behavior.to_owned(),
            },
            &user.user_id,
        )
        .await
        .and_then(proto_migration_run)
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(RunSubscriptionMigrationResponse {
            migration: Some(run).into(),
            ..Default::default()
        })
    }

    async fn list_subscription_migrations(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListSubscriptionMigrationsRequest>,
    ) -> ServiceResult<ListSubscriptionMigrationsResponse> {
        let request = request.view();
        let limit = if request.limit == 0 {
            25
        } else {
            i64::from(request.limit)
        };
        let limit = catalog_admin::validate_connect_migration_limit(limit)
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let migrations = catalog_admin::list_migrations_core(&self.state.pool, limit)
            .await
            .and_then(|migrations| {
                migrations
                    .into_iter()
                    .map(proto_migration_run)
                    .collect::<AppResult<Vec<_>>>()
            })
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListSubscriptionMigrationsResponse {
            migrations,
            ..Default::default()
        })
    }

    async fn set_organization_billing_exemption(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationBillingExemptionRequest>,
    ) -> ServiceResult<SetOrganizationBillingExemptionResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        validate_required(&[(request.organization_id, "/organization_id")])
            .map_err(|error| rpc_app_error(&error, &ctx))?;

        let mut tx = self.state.pool.begin().await.map_err(|_| {
            rpc_app_error(
                &AppError::InternalMsg("failed to start billing exemption update".into()),
                &ctx,
            )
        })?;
        let updated: Option<String> = sqlx::query_scalar(
            r#"UPDATE organizations
                  SET billing_exempt = $2, updated_at = NOW()
                WHERE id = $1
              RETURNING id"#,
        )
        .bind(request.organization_id)
        .bind(request.billing_exempt)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| {
            rpc_app_error(
                &AppError::InternalMsg("failed to update billing exemption".into()),
                &ctx,
            )
        })?;
        let organization_id = updated.ok_or_else(|| {
            rpc_app_error(&AppError::NotFound("organization not found".into()), &ctx)
        })?;
        sqlx::query(
            r#"INSERT INTO audit_logs
                   (id, timestamp, action, user_id, metadata, severity)
               VALUES
                   (gen_random_uuid()::text, NOW(), 'admin.billing.organization_exemption', $1,
                    jsonb_build_object('organization_id', $2, 'billing_exempt', $3), 'warn')"#,
        )
        .bind(&actor.user_id)
        .bind(&organization_id)
        .bind(request.billing_exempt)
        .execute(&mut *tx)
        .await
        .map_err(|_| {
            rpc_app_error(
                &AppError::InternalMsg("failed to audit billing exemption update".into()),
                &ctx,
            )
        })?;
        tx.commit().await.map_err(|_| {
            rpc_app_error(
                &AppError::InternalMsg("failed to commit billing exemption update".into()),
                &ctx,
            )
        })?;

        connectrpc::Response::ok(SetOrganizationBillingExemptionResponse {
            organization_id,
            billing_exempt: request.billing_exempt,
            ..Default::default()
        })
    }

    async fn list_confidential_organizations(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, ListConfidentialOrganizationsRequest>,
    ) -> ServiceResult<ListConfidentialOrganizationsResponse> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            r#"SELECT id, slug, name FROM organizations
                WHERE confidential_environments_enabled
                ORDER BY slug"#,
        )
        .fetch_all(&self.state.pool)
        .await
        .map_err(|_| {
            rpc_app_error(
                &AppError::InternalMsg("failed to list confidential organizations".into()),
                &ctx,
            )
        })?;
        connectrpc::Response::ok(ListConfidentialOrganizationsResponse {
            organizations: rows
                .into_iter()
                .map(|(organization_id, slug, name)| ConfidentialOrganization {
                    organization_id,
                    slug,
                    name,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })
    }

    /// Opt one organization in to or out of confidential environments. The
    /// change and its audit event commit together.
    async fn set_organization_confidential_environments(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationConfidentialEnvironmentsRequest>,
    ) -> ServiceResult<SetOrganizationConfidentialEnvironmentsResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let slug = request.organization_slug.trim();
        validate_required(&[(slug, "/organization_slug")])
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let failed =
            |message: &'static str| rpc_app_error(&AppError::InternalMsg(message.into()), &ctx);

        let mut tx = self
            .state
            .pool
            .begin()
            .await
            .map_err(|_| failed("failed to start the confidential opt-in update"))?;
        let updated: Option<(String, String, String)> = sqlx::query_as(
            r#"UPDATE organizations
                  SET confidential_environments_enabled = $2, updated_at = NOW()
                WHERE slug = $1
              RETURNING id, slug, name"#,
        )
        .bind(slug)
        .bind(request.enabled)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| failed("failed to update the confidential opt-in"))?;
        let (organization_id, slug, name) = updated.ok_or_else(|| {
            rpc_app_error(&AppError::NotFound("organization not found".into()), &ctx)
        })?;
        sqlx::query(
            r#"INSERT INTO audit_logs
                   (id, timestamp, action, user_id, metadata, severity)
               VALUES
                   (gen_random_uuid()::text, NOW(),
                    'admin.organization.confidential_environments', $1,
                    jsonb_build_object('organization_id', $2,
                                       'confidential_environments_enabled', $3),
                    'warn')"#,
        )
        .bind(&actor.user_id)
        .bind(&organization_id)
        .bind(request.enabled)
        .execute(&mut *tx)
        .await
        .map_err(|_| failed("failed to audit the confidential opt-in update"))?;
        tx.commit()
            .await
            .map_err(|_| failed("failed to commit the confidential opt-in update"))?;

        connectrpc::Response::ok(SetOrganizationConfidentialEnvironmentsResponse {
            organization: ConfidentialOrganization {
                organization_id,
                slug,
                name,
                ..Default::default()
            }
            .into(),
            enabled: request.enabled,
            ..Default::default()
        })
    }

    async fn list_systemd_organizations(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, ListSystemdOrganizationsRequest>,
    ) -> ServiceResult<ListSystemdOrganizationsResponse> {
        let organizations = catalog_admin::list_systemd_organizations_core(&self.state.pool)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListSystemdOrganizationsResponse {
            organizations: organizations
                .into_iter()
                .map(systemd_organization)
                .collect(),
            ..Default::default()
        })
    }

    /// Opt one organization in to or out of systemd environments
    /// (docs/dev/SYSTEMD-WORKSPACE.md); the change and its audit entry commit
    /// together.
    async fn set_organization_systemd_environments(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetOrganizationSystemdEnvironmentsRequest>,
    ) -> ServiceResult<SetOrganizationSystemdEnvironmentsResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.view();
        let slug = request.organization_slug.trim();
        validate_required(&[(slug, "/organization_slug")])
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let organization = catalog_admin::set_organization_systemd_environments_core(
            &self.state.pool,
            &actor.user_id,
            slug,
            request.enabled,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetOrganizationSystemdEnvironmentsResponse {
            organization: systemd_organization(organization).into(),
            enabled: request.enabled,
            ..Default::default()
        })
    }

    /// One organization's default card, for the admin credit adjustment's
    /// question (#5094). Behind the global-admin layer like the rest of this
    /// service, so it needs no membership. A real absence answers with none;
    /// a Stripe or database that couldn't answer is `unavailable`, so the
    /// question never says nothing will be charged when a card may be.
    async fn get_organization_default_card(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetOrganizationDefaultCardRequest>,
    ) -> ServiceResult<GetOrganizationDefaultCardResponse> {
        let request = request.view();
        let organization_id = request.organization_id.trim();
        validate_required(&[(organization_id, "/organization_id")])
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let card = self
            .state
            .stripe
            .org_default_card(&self.state.pool, organization_id)
            .await
            .map_err(|_| {
                rpc_app_error(
                    &AppError::ServiceUnavailable(
                        "the organization's card could not be read; retry in a moment".into(),
                    ),
                    &ctx,
                )
            })?
            .map(|card| OrganizationDefaultCard {
                brand: card.brand,
                last4: card.last4,
                ..Default::default()
            });
        connectrpc::Response::ok(GetOrganizationDefaultCardResponse {
            card: card.into(),
            ..Default::default()
        })
    }

    async fn list_rate_cards(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, ListRateCardsRequest>,
    ) -> ServiceResult<ListRateCardsResponse> {
        let rate_cards = catalog_admin::list_rate_cards_core(&self.state.pool)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListRateCardsResponse {
            rate_cards: rate_cards.into_iter().map(proto_rate_card).collect(),
            ..Default::default()
        })
    }

    /// Set one rate card's rates (docs/dev/BILLING.md "Prices"), unless it
    /// changed since the caller read it; the change and its audit entry
    /// commit together.
    async fn update_rate_card(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateRateCardRequest>,
    ) -> ServiceResult<UpdateRateCardResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let rate_card = request.rate_card.trim();
        validate_required(&[(rate_card, "/rate_card")])
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let expected_updated_at = date_time(
            request.expected_updated_at.as_option(),
            "/expected_updated_at",
        )
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let updated = catalog_admin::update_rate_card_core(
            &self.state.pool,
            &actor.user_id,
            rate_card,
            catalog_admin::RateCardUpdate {
                cpu_nano_eur_per_vcpu_hour: request.cpu_nano_eur_per_vcpu_hour,
                gvisor_cpu_nano_eur_per_vcpu_hour: request.gvisor_cpu_nano_eur_per_vcpu_hour,
                reserved_cpu_nano_eur_per_vcpu_hour: request.reserved_cpu_nano_eur_per_vcpu_hour,
                confidential_cpu_nano_eur_per_vcpu_hour: request
                    .confidential_cpu_nano_eur_per_vcpu_hour,
                memory_nano_eur_per_gib_hour: request.memory_nano_eur_per_gib_hour,
                disk_nano_eur_per_gib_hour: request.disk_nano_eur_per_gib_hour,
                parked_storage_nano_eur_per_gib_hour: request.parked_storage_nano_eur_per_gib_hour,
                cache_storage_nano_eur_per_gib_hour: None,
                snapshot_storage_nano_eur_per_gib_hour: request
                    .snapshot_storage_nano_eur_per_gib_hour,
                gvisor_compute_multiplier_bps: request.gvisor_compute_multiplier_bps,
            },
            expected_updated_at,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UpdateRateCardResponse {
            rate_card: proto_rate_card(updated).into(),
            ..Default::default()
        })
    }

    async fn list_plan_definitions(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, ListPlanDefinitionsRequest>,
    ) -> ServiceResult<ListPlanDefinitionsResponse> {
        let plans = catalog_admin::list_plan_definitions_core(&self.state.pool)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListPlanDefinitionsResponse {
            plans: plans.into_iter().map(proto_plan_definition).collect(),
            ..Default::default()
        })
    }

    async fn update_plan_definition(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdatePlanDefinitionRequest>,
    ) -> ServiceResult<UpdatePlanDefinitionResponse> {
        let actor = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let plan_key = request.plan_key.trim();
        validate_required(&[(plan_key, "/plan_key")])
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let expected_updated_at = date_time(
            request.expected_updated_at.as_option(),
            "/expected_updated_at",
        )
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let updated = catalog_admin::update_plan_definition_core(
            &self.state.pool,
            &actor.user_id,
            plan_key,
            catalog_admin::PlanDefinitionLimits {
                max_concurrent_sandboxes: request.max_concurrent_sandboxes,
                max_vcpu: request.max_vcpu,
                max_memory_gib: request.max_memory_gib,
                max_disk_gib: request.max_disk_gib,
                max_team_members: request.max_team_members,
                max_creates_per_minute: request.max_creates_per_minute,
                max_creates_per_hour: request.max_creates_per_hour,
                max_starts_per_minute: request.max_starts_per_minute,
                included_cache_storage_gib: None,
            },
            expected_updated_at,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UpdatePlanDefinitionResponse {
            plan: proto_plan_definition(updated).into(),
            ..Default::default()
        })
    }
}

fn plan_spec(plan: Option<&ProtoPlanSpec>) -> AppResult<PlanWriteBody> {
    let plan = plan.ok_or_else(|| AppError::Validation {
        errors: vec![ValidationIssue {
            path: Cow::Borrowed("/plan"),
            message: Cow::Borrowed("must be provided"),
        }],
    })?;
    validate_required(&[(&plan.display_name, "/plan/display_name")])?;
    Ok(PlanWriteBody {
        display_name: plan.display_name.to_owned(),
        price_cents: plan.price_cents,
        included_devs: plan.included_devs,
        max_concurrent_ws: plan.max_concurrent_ws,
        max_team_members: plan.max_team_members,
        storage_gb: plan.storage_gb,
        is_contact_us: plan.is_contact_us,
        is_admin_only: plan.is_admin_only,
        included_cpu_hours: plan.included_cpu_hours,
        included_mem_gb_hours: plan.included_mem_gb_hours,
        included_disk_gb_hours: plan.included_disk_gb_hours,
        cpu_overage_cents: plan.cpu_overage_cents,
        mem_overage_cents: plan.mem_overage_cents,
        disk_overage_cents: plan.disk_overage_cents,
    })
}

fn validate_required(fields: &[(&str, &'static str)]) -> AppResult<()> {
    let errors: Vec<_> = fields
        .iter()
        .filter(|(value, _)| value.trim().is_empty())
        .map(|(_, path)| ValidationIssue {
            path: Cow::Borrowed(*path),
            message: Cow::Borrowed("must not be empty"),
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(AppError::Validation { errors })
    }
}

fn proto_catalog(value: catalog::CatalogResponse) -> AppResult<GetCatalogResponse> {
    Ok(GetCatalogResponse {
        plans: value.plans.into_iter().map(proto_catalog_plan).collect(),
        prices: value.prices.into_iter().map(proto_catalog_price).collect(),
        settings: value
            .settings
            .into_iter()
            .map(proto_catalog_setting)
            .collect(),
        ..Default::default()
    })
}

fn proto_catalog_plan(value: catalog::CatalogPlan) -> ProtoCatalogPlan {
    ProtoCatalogPlan {
        resource_type: value.resource_type,
        plan_key: value.plan_key,
        plan: Some(ProtoPlanSpec {
            display_name: value.display_name,
            price_cents: value.price_cents,
            included_devs: value.included_devs,
            max_concurrent_ws: value.max_concurrent_ws,
            max_team_members: value.max_team_members,
            storage_gb: value.storage_gb,
            is_contact_us: value.is_contact_us,
            is_admin_only: value.is_admin_only,
            included_cpu_hours: value.included_cpu_hours,
            included_mem_gb_hours: value.included_mem_gb_hours,
            included_disk_gb_hours: value.included_disk_gb_hours,
            cpu_overage_cents: value.cpu_overage_cents,
            mem_overage_cents: value.mem_overage_cents,
            disk_overage_cents: value.disk_overage_cents,
            ..Default::default()
        })
        .into(),
        archived: value.archived,
        ..Default::default()
    }
}

fn proto_catalog_price(value: catalog::CatalogPrice) -> ProtoCatalogPrice {
    ProtoCatalogPrice {
        resource_type: value.resource_type,
        plan_key: value.plan_key,
        stripe_mode: value.stripe_mode,
        price_kind: value.price_kind,
        stripe_price_id: value.stripe_price_id,
        archived: value.archived,
        ..Default::default()
    }
}

fn proto_catalog_setting(value: catalog::CatalogSetting) -> ProtoCatalogSetting {
    ProtoCatalogSetting {
        setting_key: value.setting_key,
        int_value: value.int_value,
        ..Default::default()
    }
}

fn proto_migration_preview(
    value: catalog_admin::MigrationPreviewResponse,
) -> AppResult<PreviewSubscriptionMigrationResponse> {
    Ok(PreviewSubscriptionMigrationResponse {
        resource_type: value.resource_type,
        source_plan_key: value.source_plan_key,
        target_plan_key: value.target_plan_key,
        target_stripe_price_id: value.target_stripe_price_id,
        matching_count: value.matching_count,
        candidate_count: value.candidate_count,
        already_on_target: value.already_on_target,
        samples: value
            .samples
            .into_iter()
            .map(proto_migration_sample)
            .collect(),
        ..Default::default()
    })
}

fn proto_migration_sample(value: MigrationSample) -> ProtoMigrationSample {
    ProtoMigrationSample {
        scope: value.scope,
        org_id: value.org_id,
        org_slug: value.org_slug,
        stripe_subscription_id: value.stripe_subscription_id,
        status: value.status,
        current_plan_key: value.current_plan_key,
        current_stripe_price_id: (!value.current_stripe_price_id.is_empty())
            .then_some(value.current_stripe_price_id),
        ..Default::default()
    }
}

fn proto_migration_run(value: MigrationRunResponse) -> AppResult<ProtoMigrationRun> {
    let metadata = value
        .metadata
        .map(serde_json::from_value::<Struct>)
        .transpose()
        .map_err(|error| AppError::Internal(anyhow::Error::new(error)))?;
    Ok(ProtoMigrationRun {
        id: value.id,
        resource_type: value.resource_type,
        source_plan_key: value.source_plan_key,
        target_plan_key: value.target_plan_key,
        target_stripe_price_id: value.target_stripe_price_id,
        proration_behavior: value.proration_behavior,
        migrated_count: value.migrated_count,
        skipped_count: value.skipped_count,
        failed_count: value.failed_count,
        created_by: (!value.created_by.is_empty()).then_some(value.created_by),
        created_at: Some(timestamp(&value.created_at)?).into(),
        metadata: metadata.into(),
        ..Default::default()
    })
}

fn timestamp(value: &str) -> AppResult<Timestamp> {
    let parsed = time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .map_err(|error| AppError::Internal(anyhow::Error::new(error)))?;
    Ok(Timestamp::from_unix(
        parsed.unix_timestamp(),
        parsed.nanosecond() as i32,
    ))
}

/// A required request time, refused as invalid when absent or out of range.
fn date_time(value: Option<&Timestamp>, path: &'static str) -> AppResult<time::OffsetDateTime> {
    value
        .and_then(|value| {
            let nanos = u32::try_from(value.nanos).ok()?;
            if nanos >= 1_000_000_000 {
                return None;
            }
            let total_nanos = i128::from(value.seconds)
                .checked_mul(1_000_000_000)?
                .checked_add(i128::from(nanos))?;
            time::OffsetDateTime::from_unix_timestamp_nanos(total_nanos).ok()
        })
        .ok_or_else(|| AppError::Validation {
            errors: vec![ValidationIssue {
                path: Cow::Borrowed(path),
                message: Cow::Borrowed("must be a valid time"),
            }],
        })
}

fn proto_rate_card(card: catalog_admin::RateCard) -> ProtoRateCard {
    ProtoRateCard {
        rate_card: card.rate_card,
        display_name: card.display_name,
        cpu_nano_eur_per_vcpu_hour: card.rates.cpu_nano_eur_per_vcpu_hour,
        gvisor_cpu_nano_eur_per_vcpu_hour: card.rates.gvisor_cpu_nano_eur_per_vcpu_hour,
        reserved_cpu_nano_eur_per_vcpu_hour: card.rates.reserved_cpu_nano_eur_per_vcpu_hour,
        confidential_cpu_nano_eur_per_vcpu_hour: card.rates.confidential_cpu_nano_eur_per_vcpu_hour,
        memory_nano_eur_per_gib_hour: card.rates.memory_nano_eur_per_gib_hour,
        disk_nano_eur_per_gib_hour: card.rates.disk_nano_eur_per_gib_hour,
        parked_storage_nano_eur_per_gib_hour: card.rates.parked_storage_nano_eur_per_gib_hour,
        snapshot_storage_nano_eur_per_gib_hour: card.rates.snapshot_storage_nano_eur_per_gib_hour,
        gvisor_compute_multiplier_bps: card.rates.gvisor_compute_multiplier_bps,
        updated_at: Some(Timestamp::from_unix(
            card.updated_at.unix_timestamp(),
            card.updated_at.nanosecond() as i32,
        ))
        .into(),
        ..Default::default()
    }
}

fn proto_plan_definition(plan: catalog_admin::AdminPlanDefinition) -> ProtoPlanDefinition {
    ProtoPlanDefinition {
        plan_key: plan.plan_key,
        display_name: plan.display_name,
        monthly_price_cents: plan.monthly_price_cents,
        included_compute_nano_usd: plan.included_compute_nano_usd,
        max_concurrent_sandboxes: plan.max_concurrent_sandboxes,
        max_vcpu: plan.max_vcpu,
        max_memory_gib: plan.max_memory_gib,
        max_disk_gib: plan.max_disk_gib,
        max_team_members: plan.max_team_members,
        max_creates_per_minute: plan.max_creates_per_minute,
        max_creates_per_hour: plan.max_creates_per_hour,
        max_starts_per_minute: plan.max_starts_per_minute,
        updated_at: Some(Timestamp::from_unix(
            plan.updated_at.unix_timestamp(),
            plan.updated_at.nanosecond() as i32,
        ))
        .into(),
        ..Default::default()
    }
}

fn systemd_organization(organization: catalog_admin::OrganizationRef) -> SystemdOrganization {
    SystemdOrganization {
        organization_id: organization.organization_id,
        slug: organization.slug,
        name: organization.name,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use codewire_server_core::connect_error::{ConnectCode, ConnectError, ConnectErrorDetail};

    use super::*;

    #[test]
    fn missing_plan_and_large_limit_render_canonical_field_violations() {
        for (error, field) in [
            (plan_spec(None).expect_err("plan is required"), "plan"),
            (
                validate_required(&[("", "/resource_type")])
                    .expect_err("resource type is required"),
                "resource_type",
            ),
            (
                catalog_admin::validate_connect_migration_limit(101)
                    .expect_err("limit must be capped"),
                "limit",
            ),
        ] {
            let rendered = ConnectError::from_app_error(&error, None);
            assert_eq!(rendered.code, ConnectCode::InvalidArgument);
            let ConnectErrorDetail::BadRequest(detail) = &rendered.details[0] else {
                panic!("missing BadRequest detail");
            };
            assert_eq!(detail.field_violations[0].field, field);
        }
    }

    #[test]
    fn fractional_catalog_rates_remain_doubles() {
        let plan = ProtoPlanSpec {
            display_name: "Fractional rate fixture".into(),
            cpu_overage_cents: 0.5,
            mem_overage_cents: 0.25,
            disk_overage_cents: 0.125,
            ..Default::default()
        };
        let body = plan_spec(Some(&plan)).expect("proto plan maps to shared body");
        assert_eq!(body.cpu_overage_cents, 0.5);
        assert_eq!(body.mem_overage_cents, 0.25);
        assert_eq!(body.disk_overage_cents, 0.125);
    }
}
