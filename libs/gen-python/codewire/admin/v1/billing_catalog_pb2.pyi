from google.protobuf import struct_pb2 as _struct_pb2
from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class GetCatalogRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class GetCatalogResponse(_message.Message):
    __slots__ = ("plans", "prices", "settings")
    PLANS_FIELD_NUMBER: _ClassVar[int]
    PRICES_FIELD_NUMBER: _ClassVar[int]
    SETTINGS_FIELD_NUMBER: _ClassVar[int]
    plans: _containers.RepeatedCompositeFieldContainer[CatalogPlan]
    prices: _containers.RepeatedCompositeFieldContainer[CatalogPrice]
    settings: _containers.RepeatedCompositeFieldContainer[CatalogSetting]
    def __init__(self, plans: _Optional[_Iterable[_Union[CatalogPlan, _Mapping]]] = ..., prices: _Optional[_Iterable[_Union[CatalogPrice, _Mapping]]] = ..., settings: _Optional[_Iterable[_Union[CatalogSetting, _Mapping]]] = ...) -> None: ...

class PlanSpec(_message.Message):
    __slots__ = ("display_name", "price_cents", "included_devs", "max_concurrent_ws", "max_team_members", "storage_gb", "is_contact_us", "is_admin_only", "included_cpu_hours", "included_mem_gb_hours", "included_disk_gb_hours", "cpu_overage_cents", "mem_overage_cents", "disk_overage_cents")
    DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    PRICE_CENTS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_DEVS_FIELD_NUMBER: _ClassVar[int]
    MAX_CONCURRENT_WS_FIELD_NUMBER: _ClassVar[int]
    MAX_TEAM_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    STORAGE_GB_FIELD_NUMBER: _ClassVar[int]
    IS_CONTACT_US_FIELD_NUMBER: _ClassVar[int]
    IS_ADMIN_ONLY_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_CPU_HOURS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_MEM_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_DISK_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    CPU_OVERAGE_CENTS_FIELD_NUMBER: _ClassVar[int]
    MEM_OVERAGE_CENTS_FIELD_NUMBER: _ClassVar[int]
    DISK_OVERAGE_CENTS_FIELD_NUMBER: _ClassVar[int]
    display_name: str
    price_cents: int
    included_devs: int
    max_concurrent_ws: int
    max_team_members: int
    storage_gb: int
    is_contact_us: bool
    is_admin_only: bool
    included_cpu_hours: int
    included_mem_gb_hours: int
    included_disk_gb_hours: int
    cpu_overage_cents: float
    mem_overage_cents: float
    disk_overage_cents: float
    def __init__(self, display_name: _Optional[str] = ..., price_cents: _Optional[int] = ..., included_devs: _Optional[int] = ..., max_concurrent_ws: _Optional[int] = ..., max_team_members: _Optional[int] = ..., storage_gb: _Optional[int] = ..., is_contact_us: bool = ..., is_admin_only: bool = ..., included_cpu_hours: _Optional[int] = ..., included_mem_gb_hours: _Optional[int] = ..., included_disk_gb_hours: _Optional[int] = ..., cpu_overage_cents: _Optional[float] = ..., mem_overage_cents: _Optional[float] = ..., disk_overage_cents: _Optional[float] = ...) -> None: ...

class CatalogPlan(_message.Message):
    __slots__ = ("resource_type", "plan_key", "plan", "archived")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    ARCHIVED_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    plan_key: str
    plan: PlanSpec
    archived: bool
    def __init__(self, resource_type: _Optional[str] = ..., plan_key: _Optional[str] = ..., plan: _Optional[_Union[PlanSpec, _Mapping]] = ..., archived: bool = ...) -> None: ...

class CatalogPrice(_message.Message):
    __slots__ = ("resource_type", "plan_key", "stripe_mode", "price_kind", "stripe_price_id", "archived")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    STRIPE_MODE_FIELD_NUMBER: _ClassVar[int]
    PRICE_KIND_FIELD_NUMBER: _ClassVar[int]
    STRIPE_PRICE_ID_FIELD_NUMBER: _ClassVar[int]
    ARCHIVED_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    plan_key: str
    stripe_mode: str
    price_kind: str
    stripe_price_id: str
    archived: bool
    def __init__(self, resource_type: _Optional[str] = ..., plan_key: _Optional[str] = ..., stripe_mode: _Optional[str] = ..., price_kind: _Optional[str] = ..., stripe_price_id: _Optional[str] = ..., archived: bool = ...) -> None: ...

class CatalogSetting(_message.Message):
    __slots__ = ("setting_key", "int_value")
    SETTING_KEY_FIELD_NUMBER: _ClassVar[int]
    INT_VALUE_FIELD_NUMBER: _ClassVar[int]
    setting_key: str
    int_value: int
    def __init__(self, setting_key: _Optional[str] = ..., int_value: _Optional[int] = ...) -> None: ...

class CreatePlanRequest(_message.Message):
    __slots__ = ("resource_type", "plan_key", "plan")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    plan_key: str
    plan: PlanSpec
    def __init__(self, resource_type: _Optional[str] = ..., plan_key: _Optional[str] = ..., plan: _Optional[_Union[PlanSpec, _Mapping]] = ...) -> None: ...

class CreatePlanResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class UpdatePlanRequest(_message.Message):
    __slots__ = ("resource_type", "plan_key", "plan")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    plan_key: str
    plan: PlanSpec
    def __init__(self, resource_type: _Optional[str] = ..., plan_key: _Optional[str] = ..., plan: _Optional[_Union[PlanSpec, _Mapping]] = ...) -> None: ...

class UpdatePlanResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class SetPlanArchivedRequest(_message.Message):
    __slots__ = ("resource_type", "plan_key", "archived")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    ARCHIVED_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    plan_key: str
    archived: bool
    def __init__(self, resource_type: _Optional[str] = ..., plan_key: _Optional[str] = ..., archived: bool = ...) -> None: ...

class SetPlanArchivedResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class CreatePriceRequest(_message.Message):
    __slots__ = ("resource_type", "plan_key", "stripe_mode", "price_kind", "stripe_price_id")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    STRIPE_MODE_FIELD_NUMBER: _ClassVar[int]
    PRICE_KIND_FIELD_NUMBER: _ClassVar[int]
    STRIPE_PRICE_ID_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    plan_key: str
    stripe_mode: str
    price_kind: str
    stripe_price_id: str
    def __init__(self, resource_type: _Optional[str] = ..., plan_key: _Optional[str] = ..., stripe_mode: _Optional[str] = ..., price_kind: _Optional[str] = ..., stripe_price_id: _Optional[str] = ...) -> None: ...

class CreatePriceResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class UpdatePriceRequest(_message.Message):
    __slots__ = ("resource_type", "plan_key", "stripe_mode", "price_kind", "stripe_price_id")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    STRIPE_MODE_FIELD_NUMBER: _ClassVar[int]
    PRICE_KIND_FIELD_NUMBER: _ClassVar[int]
    STRIPE_PRICE_ID_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    plan_key: str
    stripe_mode: str
    price_kind: str
    stripe_price_id: str
    def __init__(self, resource_type: _Optional[str] = ..., plan_key: _Optional[str] = ..., stripe_mode: _Optional[str] = ..., price_kind: _Optional[str] = ..., stripe_price_id: _Optional[str] = ...) -> None: ...

class UpdatePriceResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class SetPriceArchivedRequest(_message.Message):
    __slots__ = ("resource_type", "plan_key", "stripe_mode", "price_kind", "archived")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    STRIPE_MODE_FIELD_NUMBER: _ClassVar[int]
    PRICE_KIND_FIELD_NUMBER: _ClassVar[int]
    ARCHIVED_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    plan_key: str
    stripe_mode: str
    price_kind: str
    archived: bool
    def __init__(self, resource_type: _Optional[str] = ..., plan_key: _Optional[str] = ..., stripe_mode: _Optional[str] = ..., price_kind: _Optional[str] = ..., archived: bool = ...) -> None: ...

class SetPriceArchivedResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class UpdateSettingRequest(_message.Message):
    __slots__ = ("setting_key", "int_value")
    SETTING_KEY_FIELD_NUMBER: _ClassVar[int]
    INT_VALUE_FIELD_NUMBER: _ClassVar[int]
    setting_key: str
    int_value: int
    def __init__(self, setting_key: _Optional[str] = ..., int_value: _Optional[int] = ...) -> None: ...

class UpdateSettingResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class PreviewSubscriptionMigrationRequest(_message.Message):
    __slots__ = ("resource_type", "source_plan_key", "target_plan_key", "sample_limit")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    SOURCE_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    TARGET_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    SAMPLE_LIMIT_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    source_plan_key: str
    target_plan_key: str
    sample_limit: int
    def __init__(self, resource_type: _Optional[str] = ..., source_plan_key: _Optional[str] = ..., target_plan_key: _Optional[str] = ..., sample_limit: _Optional[int] = ...) -> None: ...

class MigrationSample(_message.Message):
    __slots__ = ("scope", "org_id", "org_slug", "stripe_subscription_id", "status", "current_plan_key", "current_stripe_price_id")
    SCOPE_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ORG_SLUG_FIELD_NUMBER: _ClassVar[int]
    STRIPE_SUBSCRIPTION_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    CURRENT_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    CURRENT_STRIPE_PRICE_ID_FIELD_NUMBER: _ClassVar[int]
    scope: str
    org_id: str
    org_slug: str
    stripe_subscription_id: str
    status: str
    current_plan_key: str
    current_stripe_price_id: str
    def __init__(self, scope: _Optional[str] = ..., org_id: _Optional[str] = ..., org_slug: _Optional[str] = ..., stripe_subscription_id: _Optional[str] = ..., status: _Optional[str] = ..., current_plan_key: _Optional[str] = ..., current_stripe_price_id: _Optional[str] = ...) -> None: ...

class PreviewSubscriptionMigrationResponse(_message.Message):
    __slots__ = ("resource_type", "source_plan_key", "target_plan_key", "target_stripe_price_id", "matching_count", "candidate_count", "already_on_target", "samples")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    SOURCE_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    TARGET_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    TARGET_STRIPE_PRICE_ID_FIELD_NUMBER: _ClassVar[int]
    MATCHING_COUNT_FIELD_NUMBER: _ClassVar[int]
    CANDIDATE_COUNT_FIELD_NUMBER: _ClassVar[int]
    ALREADY_ON_TARGET_FIELD_NUMBER: _ClassVar[int]
    SAMPLES_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    source_plan_key: str
    target_plan_key: str
    target_stripe_price_id: str
    matching_count: int
    candidate_count: int
    already_on_target: int
    samples: _containers.RepeatedCompositeFieldContainer[MigrationSample]
    def __init__(self, resource_type: _Optional[str] = ..., source_plan_key: _Optional[str] = ..., target_plan_key: _Optional[str] = ..., target_stripe_price_id: _Optional[str] = ..., matching_count: _Optional[int] = ..., candidate_count: _Optional[int] = ..., already_on_target: _Optional[int] = ..., samples: _Optional[_Iterable[_Union[MigrationSample, _Mapping]]] = ...) -> None: ...

class RunSubscriptionMigrationRequest(_message.Message):
    __slots__ = ("resource_type", "source_plan_key", "target_plan_key", "proration_behavior")
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    SOURCE_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    TARGET_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    PRORATION_BEHAVIOR_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    source_plan_key: str
    target_plan_key: str
    proration_behavior: str
    def __init__(self, resource_type: _Optional[str] = ..., source_plan_key: _Optional[str] = ..., target_plan_key: _Optional[str] = ..., proration_behavior: _Optional[str] = ...) -> None: ...

class MigrationRun(_message.Message):
    __slots__ = ("id", "resource_type", "source_plan_key", "target_plan_key", "target_stripe_price_id", "proration_behavior", "migrated_count", "skipped_count", "failed_count", "created_by", "created_at", "metadata")
    ID_FIELD_NUMBER: _ClassVar[int]
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    SOURCE_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    TARGET_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    TARGET_STRIPE_PRICE_ID_FIELD_NUMBER: _ClassVar[int]
    PRORATION_BEHAVIOR_FIELD_NUMBER: _ClassVar[int]
    MIGRATED_COUNT_FIELD_NUMBER: _ClassVar[int]
    SKIPPED_COUNT_FIELD_NUMBER: _ClassVar[int]
    FAILED_COUNT_FIELD_NUMBER: _ClassVar[int]
    CREATED_BY_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    id: str
    resource_type: str
    source_plan_key: str
    target_plan_key: str
    target_stripe_price_id: str
    proration_behavior: str
    migrated_count: int
    skipped_count: int
    failed_count: int
    created_by: str
    created_at: _timestamp_pb2.Timestamp
    metadata: _struct_pb2.Struct
    def __init__(self, id: _Optional[str] = ..., resource_type: _Optional[str] = ..., source_plan_key: _Optional[str] = ..., target_plan_key: _Optional[str] = ..., target_stripe_price_id: _Optional[str] = ..., proration_behavior: _Optional[str] = ..., migrated_count: _Optional[int] = ..., skipped_count: _Optional[int] = ..., failed_count: _Optional[int] = ..., created_by: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., metadata: _Optional[_Union[_struct_pb2.Struct, _Mapping]] = ...) -> None: ...

class RunSubscriptionMigrationResponse(_message.Message):
    __slots__ = ("migration",)
    MIGRATION_FIELD_NUMBER: _ClassVar[int]
    migration: MigrationRun
    def __init__(self, migration: _Optional[_Union[MigrationRun, _Mapping]] = ...) -> None: ...

class ListSubscriptionMigrationsRequest(_message.Message):
    __slots__ = ("limit",)
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    limit: int
    def __init__(self, limit: _Optional[int] = ...) -> None: ...

class ListSubscriptionMigrationsResponse(_message.Message):
    __slots__ = ("migrations",)
    MIGRATIONS_FIELD_NUMBER: _ClassVar[int]
    migrations: _containers.RepeatedCompositeFieldContainer[MigrationRun]
    def __init__(self, migrations: _Optional[_Iterable[_Union[MigrationRun, _Mapping]]] = ...) -> None: ...

class SetOrganizationBillingExemptionRequest(_message.Message):
    __slots__ = ("organization_id", "billing_exempt")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    BILLING_EXEMPT_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    billing_exempt: bool
    def __init__(self, organization_id: _Optional[str] = ..., billing_exempt: bool = ...) -> None: ...

class SetOrganizationBillingExemptionResponse(_message.Message):
    __slots__ = ("organization_id", "billing_exempt")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    BILLING_EXEMPT_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    billing_exempt: bool
    def __init__(self, organization_id: _Optional[str] = ..., billing_exempt: bool = ...) -> None: ...

class ListConfidentialOrganizationsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ConfidentialOrganization(_message.Message):
    __slots__ = ("organization_id", "slug", "name")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    SLUG_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    slug: str
    name: str
    def __init__(self, organization_id: _Optional[str] = ..., slug: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class ListConfidentialOrganizationsResponse(_message.Message):
    __slots__ = ("organizations",)
    ORGANIZATIONS_FIELD_NUMBER: _ClassVar[int]
    organizations: _containers.RepeatedCompositeFieldContainer[ConfidentialOrganization]
    def __init__(self, organizations: _Optional[_Iterable[_Union[ConfidentialOrganization, _Mapping]]] = ...) -> None: ...

class SetOrganizationConfidentialEnvironmentsRequest(_message.Message):
    __slots__ = ("organization_slug", "enabled")
    ORGANIZATION_SLUG_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    organization_slug: str
    enabled: bool
    def __init__(self, organization_slug: _Optional[str] = ..., enabled: bool = ...) -> None: ...

class SetOrganizationConfidentialEnvironmentsResponse(_message.Message):
    __slots__ = ("organization", "enabled")
    ORGANIZATION_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    organization: ConfidentialOrganization
    enabled: bool
    def __init__(self, organization: _Optional[_Union[ConfidentialOrganization, _Mapping]] = ..., enabled: bool = ...) -> None: ...

class ListSystemdOrganizationsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class SystemdOrganization(_message.Message):
    __slots__ = ("organization_id", "slug", "name")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    SLUG_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    slug: str
    name: str
    def __init__(self, organization_id: _Optional[str] = ..., slug: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class ListSystemdOrganizationsResponse(_message.Message):
    __slots__ = ("organizations",)
    ORGANIZATIONS_FIELD_NUMBER: _ClassVar[int]
    organizations: _containers.RepeatedCompositeFieldContainer[SystemdOrganization]
    def __init__(self, organizations: _Optional[_Iterable[_Union[SystemdOrganization, _Mapping]]] = ...) -> None: ...

class SetOrganizationSystemdEnvironmentsRequest(_message.Message):
    __slots__ = ("organization_slug", "enabled")
    ORGANIZATION_SLUG_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    organization_slug: str
    enabled: bool
    def __init__(self, organization_slug: _Optional[str] = ..., enabled: bool = ...) -> None: ...

class SetOrganizationSystemdEnvironmentsResponse(_message.Message):
    __slots__ = ("organization", "enabled")
    ORGANIZATION_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    organization: SystemdOrganization
    enabled: bool
    def __init__(self, organization: _Optional[_Union[SystemdOrganization, _Mapping]] = ..., enabled: bool = ...) -> None: ...

class GetOrganizationDefaultCardRequest(_message.Message):
    __slots__ = ("organization_id",)
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    def __init__(self, organization_id: _Optional[str] = ...) -> None: ...

class GetOrganizationDefaultCardResponse(_message.Message):
    __slots__ = ("card",)
    CARD_FIELD_NUMBER: _ClassVar[int]
    card: OrganizationDefaultCard
    def __init__(self, card: _Optional[_Union[OrganizationDefaultCard, _Mapping]] = ...) -> None: ...

class OrganizationDefaultCard(_message.Message):
    __slots__ = ("brand", "last4")
    BRAND_FIELD_NUMBER: _ClassVar[int]
    LAST4_FIELD_NUMBER: _ClassVar[int]
    brand: str
    last4: str
    def __init__(self, brand: _Optional[str] = ..., last4: _Optional[str] = ...) -> None: ...

class ListRateCardsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class RateCard(_message.Message):
    __slots__ = ("rate_card", "display_name", "cpu_nano_eur_per_vcpu_hour", "memory_nano_eur_per_gib_hour", "disk_nano_eur_per_gib_hour", "parked_storage_nano_eur_per_gib_hour", "updated_at", "gvisor_compute_multiplier_bps", "gvisor_cpu_nano_eur_per_vcpu_hour", "reserved_cpu_nano_eur_per_vcpu_hour", "confidential_cpu_nano_eur_per_vcpu_hour", "snapshot_storage_nano_eur_per_gib_hour")
    RATE_CARD_FIELD_NUMBER: _ClassVar[int]
    DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    MEMORY_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    DISK_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    PARKED_STORAGE_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    GVISOR_COMPUTE_MULTIPLIER_BPS_FIELD_NUMBER: _ClassVar[int]
    GVISOR_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    RESERVED_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    CONFIDENTIAL_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_STORAGE_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    rate_card: str
    display_name: str
    cpu_nano_eur_per_vcpu_hour: int
    memory_nano_eur_per_gib_hour: int
    disk_nano_eur_per_gib_hour: int
    parked_storage_nano_eur_per_gib_hour: int
    updated_at: _timestamp_pb2.Timestamp
    gvisor_compute_multiplier_bps: int
    gvisor_cpu_nano_eur_per_vcpu_hour: int
    reserved_cpu_nano_eur_per_vcpu_hour: int
    confidential_cpu_nano_eur_per_vcpu_hour: int
    snapshot_storage_nano_eur_per_gib_hour: int
    def __init__(self, rate_card: _Optional[str] = ..., display_name: _Optional[str] = ..., cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., memory_nano_eur_per_gib_hour: _Optional[int] = ..., disk_nano_eur_per_gib_hour: _Optional[int] = ..., parked_storage_nano_eur_per_gib_hour: _Optional[int] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., gvisor_compute_multiplier_bps: _Optional[int] = ..., gvisor_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., reserved_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., confidential_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., snapshot_storage_nano_eur_per_gib_hour: _Optional[int] = ...) -> None: ...

class ListRateCardsResponse(_message.Message):
    __slots__ = ("rate_cards",)
    RATE_CARDS_FIELD_NUMBER: _ClassVar[int]
    rate_cards: _containers.RepeatedCompositeFieldContainer[RateCard]
    def __init__(self, rate_cards: _Optional[_Iterable[_Union[RateCard, _Mapping]]] = ...) -> None: ...

class UpdateRateCardRequest(_message.Message):
    __slots__ = ("rate_card", "cpu_nano_eur_per_vcpu_hour", "memory_nano_eur_per_gib_hour", "disk_nano_eur_per_gib_hour", "parked_storage_nano_eur_per_gib_hour", "expected_updated_at", "gvisor_compute_multiplier_bps", "gvisor_cpu_nano_eur_per_vcpu_hour", "reserved_cpu_nano_eur_per_vcpu_hour", "confidential_cpu_nano_eur_per_vcpu_hour", "snapshot_storage_nano_eur_per_gib_hour")
    RATE_CARD_FIELD_NUMBER: _ClassVar[int]
    CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    MEMORY_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    DISK_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    PARKED_STORAGE_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    GVISOR_COMPUTE_MULTIPLIER_BPS_FIELD_NUMBER: _ClassVar[int]
    GVISOR_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    RESERVED_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    CONFIDENTIAL_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_STORAGE_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    rate_card: str
    cpu_nano_eur_per_vcpu_hour: int
    memory_nano_eur_per_gib_hour: int
    disk_nano_eur_per_gib_hour: int
    parked_storage_nano_eur_per_gib_hour: int
    expected_updated_at: _timestamp_pb2.Timestamp
    gvisor_compute_multiplier_bps: int
    gvisor_cpu_nano_eur_per_vcpu_hour: int
    reserved_cpu_nano_eur_per_vcpu_hour: int
    confidential_cpu_nano_eur_per_vcpu_hour: int
    snapshot_storage_nano_eur_per_gib_hour: int
    def __init__(self, rate_card: _Optional[str] = ..., cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., memory_nano_eur_per_gib_hour: _Optional[int] = ..., disk_nano_eur_per_gib_hour: _Optional[int] = ..., parked_storage_nano_eur_per_gib_hour: _Optional[int] = ..., expected_updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., gvisor_compute_multiplier_bps: _Optional[int] = ..., gvisor_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., reserved_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., confidential_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., snapshot_storage_nano_eur_per_gib_hour: _Optional[int] = ...) -> None: ...

class UpdateRateCardResponse(_message.Message):
    __slots__ = ("rate_card",)
    RATE_CARD_FIELD_NUMBER: _ClassVar[int]
    rate_card: RateCard
    def __init__(self, rate_card: _Optional[_Union[RateCard, _Mapping]] = ...) -> None: ...

class ListPlanDefinitionsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class PlanDefinition(_message.Message):
    __slots__ = ("plan_key", "display_name", "monthly_price_cents", "included_compute_nano_usd", "max_concurrent_sandboxes", "max_vcpu", "max_memory_gib", "max_disk_gib", "max_team_members", "updated_at", "max_creates_per_minute", "max_creates_per_hour", "max_starts_per_minute")
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    MONTHLY_PRICE_CENTS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_COMPUTE_NANO_USD_FIELD_NUMBER: _ClassVar[int]
    MAX_CONCURRENT_SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    MAX_VCPU_FIELD_NUMBER: _ClassVar[int]
    MAX_MEMORY_GIB_FIELD_NUMBER: _ClassVar[int]
    MAX_DISK_GIB_FIELD_NUMBER: _ClassVar[int]
    MAX_TEAM_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    MAX_CREATES_PER_MINUTE_FIELD_NUMBER: _ClassVar[int]
    MAX_CREATES_PER_HOUR_FIELD_NUMBER: _ClassVar[int]
    MAX_STARTS_PER_MINUTE_FIELD_NUMBER: _ClassVar[int]
    plan_key: str
    display_name: str
    monthly_price_cents: int
    included_compute_nano_usd: int
    max_concurrent_sandboxes: int
    max_vcpu: int
    max_memory_gib: int
    max_disk_gib: int
    max_team_members: int
    updated_at: _timestamp_pb2.Timestamp
    max_creates_per_minute: int
    max_creates_per_hour: int
    max_starts_per_minute: int
    def __init__(self, plan_key: _Optional[str] = ..., display_name: _Optional[str] = ..., monthly_price_cents: _Optional[int] = ..., included_compute_nano_usd: _Optional[int] = ..., max_concurrent_sandboxes: _Optional[int] = ..., max_vcpu: _Optional[int] = ..., max_memory_gib: _Optional[int] = ..., max_disk_gib: _Optional[int] = ..., max_team_members: _Optional[int] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., max_creates_per_minute: _Optional[int] = ..., max_creates_per_hour: _Optional[int] = ..., max_starts_per_minute: _Optional[int] = ...) -> None: ...

class ListPlanDefinitionsResponse(_message.Message):
    __slots__ = ("plans",)
    PLANS_FIELD_NUMBER: _ClassVar[int]
    plans: _containers.RepeatedCompositeFieldContainer[PlanDefinition]
    def __init__(self, plans: _Optional[_Iterable[_Union[PlanDefinition, _Mapping]]] = ...) -> None: ...

class UpdatePlanDefinitionRequest(_message.Message):
    __slots__ = ("plan_key", "max_concurrent_sandboxes", "max_vcpu", "max_memory_gib", "max_disk_gib", "max_team_members", "expected_updated_at", "max_creates_per_minute", "max_creates_per_hour", "max_starts_per_minute")
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    MAX_CONCURRENT_SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    MAX_VCPU_FIELD_NUMBER: _ClassVar[int]
    MAX_MEMORY_GIB_FIELD_NUMBER: _ClassVar[int]
    MAX_DISK_GIB_FIELD_NUMBER: _ClassVar[int]
    MAX_TEAM_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    MAX_CREATES_PER_MINUTE_FIELD_NUMBER: _ClassVar[int]
    MAX_CREATES_PER_HOUR_FIELD_NUMBER: _ClassVar[int]
    MAX_STARTS_PER_MINUTE_FIELD_NUMBER: _ClassVar[int]
    plan_key: str
    max_concurrent_sandboxes: int
    max_vcpu: int
    max_memory_gib: int
    max_disk_gib: int
    max_team_members: int
    expected_updated_at: _timestamp_pb2.Timestamp
    max_creates_per_minute: int
    max_creates_per_hour: int
    max_starts_per_minute: int
    def __init__(self, plan_key: _Optional[str] = ..., max_concurrent_sandboxes: _Optional[int] = ..., max_vcpu: _Optional[int] = ..., max_memory_gib: _Optional[int] = ..., max_disk_gib: _Optional[int] = ..., max_team_members: _Optional[int] = ..., expected_updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., max_creates_per_minute: _Optional[int] = ..., max_creates_per_hour: _Optional[int] = ..., max_starts_per_minute: _Optional[int] = ...) -> None: ...

class UpdatePlanDefinitionResponse(_message.Message):
    __slots__ = ("plan",)
    PLAN_FIELD_NUMBER: _ClassVar[int]
    plan: PlanDefinition
    def __init__(self, plan: _Optional[_Union[PlanDefinition, _Mapping]] = ...) -> None: ...
