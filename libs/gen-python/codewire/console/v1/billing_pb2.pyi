from google.protobuf import struct_pb2 as _struct_pb2
from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class AddCreditOutcome(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ADD_CREDIT_OUTCOME_UNSPECIFIED: _ClassVar[AddCreditOutcome]
    ADD_CREDIT_OUTCOME_PAID: _ClassVar[AddCreditOutcome]
    ADD_CREDIT_OUTCOME_ACTION_REQUIRED: _ClassVar[AddCreditOutcome]
    ADD_CREDIT_OUTCOME_REFUSED: _ClassVar[AddCreditOutcome]

class AddCreditRefusal(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ADD_CREDIT_REFUSAL_UNSPECIFIED: _ClassVar[AddCreditRefusal]
    ADD_CREDIT_REFUSAL_DECLINED: _ClassVar[AddCreditRefusal]
    ADD_CREDIT_REFUSAL_IN_PROGRESS: _ClassVar[AddCreditRefusal]

class CardSetupSettlement(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CARD_SETUP_SETTLEMENT_UNSPECIFIED: _ClassVar[CardSetupSettlement]
    CARD_SETUP_SETTLEMENT_FUNDED: _ClassVar[CardSetupSettlement]
    CARD_SETUP_SETTLEMENT_TOPPED_UP: _ClassVar[CardSetupSettlement]
    CARD_SETUP_SETTLEMENT_PENDING: _ClassVar[CardSetupSettlement]
    CARD_SETUP_SETTLEMENT_OUT_OF_CREDIT: _ClassVar[CardSetupSettlement]
    CARD_SETUP_SETTLEMENT_NOT_ENFORCED: _ClassVar[CardSetupSettlement]
ADD_CREDIT_OUTCOME_UNSPECIFIED: AddCreditOutcome
ADD_CREDIT_OUTCOME_PAID: AddCreditOutcome
ADD_CREDIT_OUTCOME_ACTION_REQUIRED: AddCreditOutcome
ADD_CREDIT_OUTCOME_REFUSED: AddCreditOutcome
ADD_CREDIT_REFUSAL_UNSPECIFIED: AddCreditRefusal
ADD_CREDIT_REFUSAL_DECLINED: AddCreditRefusal
ADD_CREDIT_REFUSAL_IN_PROGRESS: AddCreditRefusal
CARD_SETUP_SETTLEMENT_UNSPECIFIED: CardSetupSettlement
CARD_SETUP_SETTLEMENT_FUNDED: CardSetupSettlement
CARD_SETUP_SETTLEMENT_TOPPED_UP: CardSetupSettlement
CARD_SETUP_SETTLEMENT_PENDING: CardSetupSettlement
CARD_SETUP_SETTLEMENT_OUT_OF_CREDIT: CardSetupSettlement
CARD_SETUP_SETTLEMENT_NOT_ENFORCED: CardSetupSettlement

class ListOrgPlansRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ListOrgPlansResponse(_message.Message):
    __slots__ = ("plans",)
    class PlansEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: OrgPlan
        def __init__(self, key: _Optional[str] = ..., value: _Optional[_Union[OrgPlan, _Mapping]] = ...) -> None: ...
    PLANS_FIELD_NUMBER: _ClassVar[int]
    plans: _containers.MessageMap[str, OrgPlan]
    def __init__(self, plans: _Optional[_Mapping[str, OrgPlan]] = ...) -> None: ...

class OrgPlan(_message.Message):
    __slots__ = ("display_name", "price_cents", "included_devs", "max_concurrent_ws", "max_team_members", "storage_gb", "is_contact_us", "archived")
    DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    PRICE_CENTS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_DEVS_FIELD_NUMBER: _ClassVar[int]
    MAX_CONCURRENT_WS_FIELD_NUMBER: _ClassVar[int]
    MAX_TEAM_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    STORAGE_GB_FIELD_NUMBER: _ClassVar[int]
    IS_CONTACT_US_FIELD_NUMBER: _ClassVar[int]
    ARCHIVED_FIELD_NUMBER: _ClassVar[int]
    display_name: str
    price_cents: int
    included_devs: int
    max_concurrent_ws: int
    max_team_members: int
    storage_gb: int
    is_contact_us: bool
    archived: bool
    def __init__(self, display_name: _Optional[str] = ..., price_cents: _Optional[int] = ..., included_devs: _Optional[int] = ..., max_concurrent_ws: _Optional[int] = ..., max_team_members: _Optional[int] = ..., storage_gb: _Optional[int] = ..., is_contact_us: bool = ..., archived: bool = ...) -> None: ...

class ListResourcePlansRequest(_message.Message):
    __slots__ = ("resource_type",)
    RESOURCE_TYPE_FIELD_NUMBER: _ClassVar[int]
    resource_type: str
    def __init__(self, resource_type: _Optional[str] = ...) -> None: ...

class ListResourcePlansResponse(_message.Message):
    __slots__ = ("plans",)
    class PlansEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: ResourcePlan
        def __init__(self, key: _Optional[str] = ..., value: _Optional[_Union[ResourcePlan, _Mapping]] = ...) -> None: ...
    PLANS_FIELD_NUMBER: _ClassVar[int]
    plans: _containers.MessageMap[str, ResourcePlan]
    def __init__(self, plans: _Optional[_Mapping[str, ResourcePlan]] = ...) -> None: ...

class ResourcePlan(_message.Message):
    __slots__ = ("display_name", "price_cents", "included_devs", "max_concurrent_ws", "max_team_members", "storage_gb", "is_contact_us", "is_admin_only", "archived", "included_cpu_hours", "included_mem_gb_hours", "included_disk_gb_hours", "cpu_overage_millicents", "mem_overage_millicents", "disk_overage_millicents")
    DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    PRICE_CENTS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_DEVS_FIELD_NUMBER: _ClassVar[int]
    MAX_CONCURRENT_WS_FIELD_NUMBER: _ClassVar[int]
    MAX_TEAM_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    STORAGE_GB_FIELD_NUMBER: _ClassVar[int]
    IS_CONTACT_US_FIELD_NUMBER: _ClassVar[int]
    IS_ADMIN_ONLY_FIELD_NUMBER: _ClassVar[int]
    ARCHIVED_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_CPU_HOURS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_MEM_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_DISK_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    CPU_OVERAGE_MILLICENTS_FIELD_NUMBER: _ClassVar[int]
    MEM_OVERAGE_MILLICENTS_FIELD_NUMBER: _ClassVar[int]
    DISK_OVERAGE_MILLICENTS_FIELD_NUMBER: _ClassVar[int]
    display_name: str
    price_cents: int
    included_devs: int
    max_concurrent_ws: int
    max_team_members: int
    storage_gb: int
    is_contact_us: bool
    is_admin_only: bool
    archived: bool
    included_cpu_hours: int
    included_mem_gb_hours: int
    included_disk_gb_hours: int
    cpu_overage_millicents: int
    mem_overage_millicents: int
    disk_overage_millicents: int
    def __init__(self, display_name: _Optional[str] = ..., price_cents: _Optional[int] = ..., included_devs: _Optional[int] = ..., max_concurrent_ws: _Optional[int] = ..., max_team_members: _Optional[int] = ..., storage_gb: _Optional[int] = ..., is_contact_us: bool = ..., is_admin_only: bool = ..., archived: bool = ..., included_cpu_hours: _Optional[int] = ..., included_mem_gb_hours: _Optional[int] = ..., included_disk_gb_hours: _Optional[int] = ..., cpu_overage_millicents: _Optional[int] = ..., mem_overage_millicents: _Optional[int] = ..., disk_overage_millicents: _Optional[int] = ...) -> None: ...

class GetSignupCreditRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class GetSignupCreditResponse(_message.Message):
    __slots__ = ("amount_nano_eur", "card_added_credit_nano_eur")
    AMOUNT_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    CARD_ADDED_CREDIT_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    amount_nano_eur: int
    card_added_credit_nano_eur: int
    def __init__(self, amount_nano_eur: _Optional[int] = ..., card_added_credit_nano_eur: _Optional[int] = ...) -> None: ...

class GetPublicRatesRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class PublicPlanDefinition(_message.Message):
    __slots__ = ("plan_key", "display_name", "monthly_price_cents", "included_compute_nano_usd", "max_concurrent_sandboxes", "max_vcpu", "max_memory_gib", "max_disk_gib", "max_team_members", "max_creates_per_minute", "max_creates_per_hour", "max_starts_per_minute")
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    MONTHLY_PRICE_CENTS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_COMPUTE_NANO_USD_FIELD_NUMBER: _ClassVar[int]
    MAX_CONCURRENT_SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    MAX_VCPU_FIELD_NUMBER: _ClassVar[int]
    MAX_MEMORY_GIB_FIELD_NUMBER: _ClassVar[int]
    MAX_DISK_GIB_FIELD_NUMBER: _ClassVar[int]
    MAX_TEAM_MEMBERS_FIELD_NUMBER: _ClassVar[int]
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
    max_creates_per_minute: int
    max_creates_per_hour: int
    max_starts_per_minute: int
    def __init__(self, plan_key: _Optional[str] = ..., display_name: _Optional[str] = ..., monthly_price_cents: _Optional[int] = ..., included_compute_nano_usd: _Optional[int] = ..., max_concurrent_sandboxes: _Optional[int] = ..., max_vcpu: _Optional[int] = ..., max_memory_gib: _Optional[int] = ..., max_disk_gib: _Optional[int] = ..., max_team_members: _Optional[int] = ..., max_creates_per_minute: _Optional[int] = ..., max_creates_per_hour: _Optional[int] = ..., max_starts_per_minute: _Optional[int] = ...) -> None: ...

class GetPublicRatesResponse(_message.Message):
    __slots__ = ("cpu_nano_eur_per_vcpu_hour", "memory_nano_eur_per_gib_hour", "disk_nano_eur_per_gib_hour", "parked_storage_nano_eur_per_gib_hour", "gvisor_compute_multiplier_bps", "plans", "gvisor_cpu_nano_eur_per_vcpu_hour", "reserved_cpu_nano_eur_per_vcpu_hour", "confidential_cpu_nano_eur_per_vcpu_hour", "snapshot_storage_nano_eur_per_gib_hour")
    CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    MEMORY_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    DISK_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    PARKED_STORAGE_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    GVISOR_COMPUTE_MULTIPLIER_BPS_FIELD_NUMBER: _ClassVar[int]
    PLANS_FIELD_NUMBER: _ClassVar[int]
    GVISOR_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    RESERVED_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    CONFIDENTIAL_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_STORAGE_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    cpu_nano_eur_per_vcpu_hour: int
    memory_nano_eur_per_gib_hour: int
    disk_nano_eur_per_gib_hour: int
    parked_storage_nano_eur_per_gib_hour: int
    gvisor_compute_multiplier_bps: int
    plans: _containers.RepeatedCompositeFieldContainer[PublicPlanDefinition]
    gvisor_cpu_nano_eur_per_vcpu_hour: int
    reserved_cpu_nano_eur_per_vcpu_hour: int
    confidential_cpu_nano_eur_per_vcpu_hour: int
    snapshot_storage_nano_eur_per_gib_hour: int
    def __init__(self, cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., memory_nano_eur_per_gib_hour: _Optional[int] = ..., disk_nano_eur_per_gib_hour: _Optional[int] = ..., parked_storage_nano_eur_per_gib_hour: _Optional[int] = ..., gvisor_compute_multiplier_bps: _Optional[int] = ..., plans: _Optional[_Iterable[_Union[PublicPlanDefinition, _Mapping]]] = ..., gvisor_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., reserved_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., confidential_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., snapshot_storage_nano_eur_per_gib_hour: _Optional[int] = ...) -> None: ...

class GetBillingOverviewRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class GetBillingOverviewResponse(_message.Message):
    __slots__ = ("billing_enabled", "has_payment_method", "plan", "plan_display_name", "status", "trial_end", "trial_days", "seat_count", "included_devs", "extra_seat_price_cents", "limits", "current_period_end", "active_subscriptions", "total_monthly_cost_cents", "current_month_usage", "credit_balance_nano_eur", "rates", "unmetered", "auto_top_up_enabled", "auto_top_up_cents", "credit_exhausted_at", "month_usage_nano_eur", "default_card", "top_up_charging_cents", "credit_enforced", "plan_price_cents", "allowance_granted_nano_usd", "allowance_drawn_nano_usd", "allowance_period_end", "cancel_at_period_end", "max_vcpu", "max_memory_gib", "max_disk_gib", "max_concurrent_sandboxes", "max_team_members", "pending_plan", "cloud_activation_pending", "card_added_credit_eligible", "usage_discount_bps", "running_disk_gb_hours", "running_disk_cost_nano_usd", "parked_disk_gb_hours", "parked_disk_cost_nano_usd", "snapshot_storage_gb_hours", "snapshot_free_tier_gib", "snapshot_storage_cost_nano_usd", "snapshot_storage_rate_nano_usd_per_gib_hour")
    BILLING_ENABLED_FIELD_NUMBER: _ClassVar[int]
    HAS_PAYMENT_METHOD_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    PLAN_DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    TRIAL_END_FIELD_NUMBER: _ClassVar[int]
    TRIAL_DAYS_FIELD_NUMBER: _ClassVar[int]
    SEAT_COUNT_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_DEVS_FIELD_NUMBER: _ClassVar[int]
    EXTRA_SEAT_PRICE_CENTS_FIELD_NUMBER: _ClassVar[int]
    LIMITS_FIELD_NUMBER: _ClassVar[int]
    CURRENT_PERIOD_END_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_SUBSCRIPTIONS_FIELD_NUMBER: _ClassVar[int]
    TOTAL_MONTHLY_COST_CENTS_FIELD_NUMBER: _ClassVar[int]
    CURRENT_MONTH_USAGE_FIELD_NUMBER: _ClassVar[int]
    CREDIT_BALANCE_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    RATES_FIELD_NUMBER: _ClassVar[int]
    UNMETERED_FIELD_NUMBER: _ClassVar[int]
    AUTO_TOP_UP_ENABLED_FIELD_NUMBER: _ClassVar[int]
    AUTO_TOP_UP_CENTS_FIELD_NUMBER: _ClassVar[int]
    CREDIT_EXHAUSTED_AT_FIELD_NUMBER: _ClassVar[int]
    MONTH_USAGE_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_CARD_FIELD_NUMBER: _ClassVar[int]
    TOP_UP_CHARGING_CENTS_FIELD_NUMBER: _ClassVar[int]
    CREDIT_ENFORCED_FIELD_NUMBER: _ClassVar[int]
    PLAN_PRICE_CENTS_FIELD_NUMBER: _ClassVar[int]
    ALLOWANCE_GRANTED_NANO_USD_FIELD_NUMBER: _ClassVar[int]
    ALLOWANCE_DRAWN_NANO_USD_FIELD_NUMBER: _ClassVar[int]
    ALLOWANCE_PERIOD_END_FIELD_NUMBER: _ClassVar[int]
    CANCEL_AT_PERIOD_END_FIELD_NUMBER: _ClassVar[int]
    MAX_VCPU_FIELD_NUMBER: _ClassVar[int]
    MAX_MEMORY_GIB_FIELD_NUMBER: _ClassVar[int]
    MAX_DISK_GIB_FIELD_NUMBER: _ClassVar[int]
    MAX_CONCURRENT_SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    MAX_TEAM_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    PENDING_PLAN_FIELD_NUMBER: _ClassVar[int]
    CLOUD_ACTIVATION_PENDING_FIELD_NUMBER: _ClassVar[int]
    CARD_ADDED_CREDIT_ELIGIBLE_FIELD_NUMBER: _ClassVar[int]
    USAGE_DISCOUNT_BPS_FIELD_NUMBER: _ClassVar[int]
    RUNNING_DISK_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    RUNNING_DISK_COST_NANO_USD_FIELD_NUMBER: _ClassVar[int]
    PARKED_DISK_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    PARKED_DISK_COST_NANO_USD_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_STORAGE_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_FREE_TIER_GIB_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_STORAGE_COST_NANO_USD_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_STORAGE_RATE_NANO_USD_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    billing_enabled: bool
    has_payment_method: bool
    plan: str
    plan_display_name: str
    status: str
    trial_end: _timestamp_pb2.Timestamp
    trial_days: int
    seat_count: int
    included_devs: int
    extra_seat_price_cents: int
    limits: BillingLimits
    current_period_end: _timestamp_pb2.Timestamp
    active_subscriptions: int
    total_monthly_cost_cents: int
    current_month_usage: UsageSummary
    credit_balance_nano_eur: int
    rates: CreditRates
    unmetered: bool
    auto_top_up_enabled: bool
    auto_top_up_cents: int
    credit_exhausted_at: _timestamp_pb2.Timestamp
    month_usage_nano_eur: int
    default_card: PaymentCard
    top_up_charging_cents: int
    credit_enforced: bool
    plan_price_cents: int
    allowance_granted_nano_usd: int
    allowance_drawn_nano_usd: int
    allowance_period_end: _timestamp_pb2.Timestamp
    cancel_at_period_end: bool
    max_vcpu: int
    max_memory_gib: int
    max_disk_gib: int
    max_concurrent_sandboxes: int
    max_team_members: int
    pending_plan: str
    cloud_activation_pending: bool
    card_added_credit_eligible: bool
    usage_discount_bps: int
    running_disk_gb_hours: float
    running_disk_cost_nano_usd: int
    parked_disk_gb_hours: float
    parked_disk_cost_nano_usd: int
    snapshot_storage_gb_hours: float
    snapshot_free_tier_gib: int
    snapshot_storage_cost_nano_usd: int
    snapshot_storage_rate_nano_usd_per_gib_hour: int
    def __init__(self, billing_enabled: bool = ..., has_payment_method: bool = ..., plan: _Optional[str] = ..., plan_display_name: _Optional[str] = ..., status: _Optional[str] = ..., trial_end: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., trial_days: _Optional[int] = ..., seat_count: _Optional[int] = ..., included_devs: _Optional[int] = ..., extra_seat_price_cents: _Optional[int] = ..., limits: _Optional[_Union[BillingLimits, _Mapping]] = ..., current_period_end: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., active_subscriptions: _Optional[int] = ..., total_monthly_cost_cents: _Optional[int] = ..., current_month_usage: _Optional[_Union[UsageSummary, _Mapping]] = ..., credit_balance_nano_eur: _Optional[int] = ..., rates: _Optional[_Union[CreditRates, _Mapping]] = ..., unmetered: bool = ..., auto_top_up_enabled: bool = ..., auto_top_up_cents: _Optional[int] = ..., credit_exhausted_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., month_usage_nano_eur: _Optional[int] = ..., default_card: _Optional[_Union[PaymentCard, _Mapping]] = ..., top_up_charging_cents: _Optional[int] = ..., credit_enforced: bool = ..., plan_price_cents: _Optional[int] = ..., allowance_granted_nano_usd: _Optional[int] = ..., allowance_drawn_nano_usd: _Optional[int] = ..., allowance_period_end: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., cancel_at_period_end: bool = ..., max_vcpu: _Optional[int] = ..., max_memory_gib: _Optional[int] = ..., max_disk_gib: _Optional[int] = ..., max_concurrent_sandboxes: _Optional[int] = ..., max_team_members: _Optional[int] = ..., pending_plan: _Optional[str] = ..., cloud_activation_pending: bool = ..., card_added_credit_eligible: bool = ..., usage_discount_bps: _Optional[int] = ..., running_disk_gb_hours: _Optional[float] = ..., running_disk_cost_nano_usd: _Optional[int] = ..., parked_disk_gb_hours: _Optional[float] = ..., parked_disk_cost_nano_usd: _Optional[int] = ..., snapshot_storage_gb_hours: _Optional[float] = ..., snapshot_free_tier_gib: _Optional[int] = ..., snapshot_storage_cost_nano_usd: _Optional[int] = ..., snapshot_storage_rate_nano_usd_per_gib_hour: _Optional[int] = ...) -> None: ...

class PaymentCard(_message.Message):
    __slots__ = ("brand", "last4", "exp_month", "exp_year")
    BRAND_FIELD_NUMBER: _ClassVar[int]
    LAST4_FIELD_NUMBER: _ClassVar[int]
    EXP_MONTH_FIELD_NUMBER: _ClassVar[int]
    EXP_YEAR_FIELD_NUMBER: _ClassVar[int]
    brand: str
    last4: str
    exp_month: int
    exp_year: int
    def __init__(self, brand: _Optional[str] = ..., last4: _Optional[str] = ..., exp_month: _Optional[int] = ..., exp_year: _Optional[int] = ...) -> None: ...

class CreditRates(_message.Message):
    __slots__ = ("cpu_nano_eur_per_vcpu_hour", "memory_nano_eur_per_gib_hour", "disk_nano_eur_per_gib_hour", "gvisor_cpu_nano_eur_per_vcpu_hour", "reserved_cpu_nano_eur_per_vcpu_hour", "confidential_cpu_nano_eur_per_vcpu_hour", "parked_storage_nano_eur_per_gib_hour", "snapshot_storage_nano_eur_per_gib_hour")
    CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    MEMORY_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    DISK_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    GVISOR_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    RESERVED_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    CONFIDENTIAL_CPU_NANO_EUR_PER_VCPU_HOUR_FIELD_NUMBER: _ClassVar[int]
    PARKED_STORAGE_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_STORAGE_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    cpu_nano_eur_per_vcpu_hour: int
    memory_nano_eur_per_gib_hour: int
    disk_nano_eur_per_gib_hour: int
    gvisor_cpu_nano_eur_per_vcpu_hour: int
    reserved_cpu_nano_eur_per_vcpu_hour: int
    confidential_cpu_nano_eur_per_vcpu_hour: int
    parked_storage_nano_eur_per_gib_hour: int
    snapshot_storage_nano_eur_per_gib_hour: int
    def __init__(self, cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., memory_nano_eur_per_gib_hour: _Optional[int] = ..., disk_nano_eur_per_gib_hour: _Optional[int] = ..., gvisor_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., reserved_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., confidential_cpu_nano_eur_per_vcpu_hour: _Optional[int] = ..., parked_storage_nano_eur_per_gib_hour: _Optional[int] = ..., snapshot_storage_nano_eur_per_gib_hour: _Optional[int] = ...) -> None: ...

class UpdateAutoTopUpRequest(_message.Message):
    __slots__ = ("org_id", "enabled", "amount_cents")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_CENTS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    enabled: bool
    amount_cents: int
    def __init__(self, org_id: _Optional[str] = ..., enabled: bool = ..., amount_cents: _Optional[int] = ...) -> None: ...

class UpdateAutoTopUpResponse(_message.Message):
    __slots__ = ("enabled", "amount_cents")
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_CENTS_FIELD_NUMBER: _ClassVar[int]
    enabled: bool
    amount_cents: int
    def __init__(self, enabled: bool = ..., amount_cents: _Optional[int] = ...) -> None: ...

class AddCreditRequest(_message.Message):
    __slots__ = ("org_id", "amount_cents", "request_id", "success_url", "cancel_url")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_CENTS_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_URL_FIELD_NUMBER: _ClassVar[int]
    CANCEL_URL_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    amount_cents: int
    request_id: str
    success_url: str
    cancel_url: str
    def __init__(self, org_id: _Optional[str] = ..., amount_cents: _Optional[int] = ..., request_id: _Optional[str] = ..., success_url: _Optional[str] = ..., cancel_url: _Optional[str] = ...) -> None: ...

class AddCreditResponse(_message.Message):
    __slots__ = ("outcome", "amount_cents", "payment_url", "refusal", "decline_code")
    OUTCOME_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_CENTS_FIELD_NUMBER: _ClassVar[int]
    PAYMENT_URL_FIELD_NUMBER: _ClassVar[int]
    REFUSAL_FIELD_NUMBER: _ClassVar[int]
    DECLINE_CODE_FIELD_NUMBER: _ClassVar[int]
    outcome: AddCreditOutcome
    amount_cents: int
    payment_url: str
    refusal: AddCreditRefusal
    decline_code: str
    def __init__(self, outcome: _Optional[_Union[AddCreditOutcome, str]] = ..., amount_cents: _Optional[int] = ..., payment_url: _Optional[str] = ..., refusal: _Optional[_Union[AddCreditRefusal, str]] = ..., decline_code: _Optional[str] = ...) -> None: ...

class ListPaymentMethodsRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ListPaymentMethodsResponse(_message.Message):
    __slots__ = ("payment_methods", "default_id", "publishable_key")
    PAYMENT_METHODS_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_ID_FIELD_NUMBER: _ClassVar[int]
    PUBLISHABLE_KEY_FIELD_NUMBER: _ClassVar[int]
    payment_methods: _containers.RepeatedCompositeFieldContainer[SavedPaymentMethod]
    default_id: str
    publishable_key: str
    def __init__(self, payment_methods: _Optional[_Iterable[_Union[SavedPaymentMethod, _Mapping]]] = ..., default_id: _Optional[str] = ..., publishable_key: _Optional[str] = ...) -> None: ...

class SavedPaymentMethod(_message.Message):
    __slots__ = ("id", "card")
    ID_FIELD_NUMBER: _ClassVar[int]
    CARD_FIELD_NUMBER: _ClassVar[int]
    id: str
    card: PaymentCard
    def __init__(self, id: _Optional[str] = ..., card: _Optional[_Union[PaymentCard, _Mapping]] = ...) -> None: ...

class BeginCardSetupRequest(_message.Message):
    __slots__ = ("org_id", "auto_top_up_enabled", "auto_top_up_cents", "credit_cents")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AUTO_TOP_UP_ENABLED_FIELD_NUMBER: _ClassVar[int]
    AUTO_TOP_UP_CENTS_FIELD_NUMBER: _ClassVar[int]
    CREDIT_CENTS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    auto_top_up_enabled: bool
    auto_top_up_cents: int
    credit_cents: int
    def __init__(self, org_id: _Optional[str] = ..., auto_top_up_enabled: bool = ..., auto_top_up_cents: _Optional[int] = ..., credit_cents: _Optional[int] = ...) -> None: ...

class BeginCardSetupResponse(_message.Message):
    __slots__ = ("client_secret",)
    CLIENT_SECRET_FIELD_NUMBER: _ClassVar[int]
    client_secret: str
    def __init__(self, client_secret: _Optional[str] = ...) -> None: ...

class FinishCardSetupRequest(_message.Message):
    __slots__ = ("org_id", "setup_intent_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SETUP_INTENT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    setup_intent_id: str
    def __init__(self, org_id: _Optional[str] = ..., setup_intent_id: _Optional[str] = ...) -> None: ...

class FinishCardSetupResponse(_message.Message):
    __slots__ = ("settlement", "credit", "auto_top_up_enabled")
    SETTLEMENT_FIELD_NUMBER: _ClassVar[int]
    CREDIT_FIELD_NUMBER: _ClassVar[int]
    AUTO_TOP_UP_ENABLED_FIELD_NUMBER: _ClassVar[int]
    settlement: CardSetupSettlement
    credit: AddCreditResponse
    auto_top_up_enabled: bool
    def __init__(self, settlement: _Optional[_Union[CardSetupSettlement, str]] = ..., credit: _Optional[_Union[AddCreditResponse, _Mapping]] = ..., auto_top_up_enabled: bool = ...) -> None: ...

class SetDefaultPaymentMethodRequest(_message.Message):
    __slots__ = ("org_id", "payment_method_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PAYMENT_METHOD_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    payment_method_id: str
    def __init__(self, org_id: _Optional[str] = ..., payment_method_id: _Optional[str] = ...) -> None: ...

class SetDefaultPaymentMethodResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class RemovePaymentMethodRequest(_message.Message):
    __slots__ = ("org_id", "payment_method_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PAYMENT_METHOD_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    payment_method_id: str
    def __init__(self, org_id: _Optional[str] = ..., payment_method_id: _Optional[str] = ...) -> None: ...

class RemovePaymentMethodResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class BillingLimitUsage(_message.Message):
    __slots__ = ("used", "max")
    USED_FIELD_NUMBER: _ClassVar[int]
    MAX_FIELD_NUMBER: _ClassVar[int]
    used: int
    max: int
    def __init__(self, used: _Optional[int] = ..., max: _Optional[int] = ...) -> None: ...

class BillingLimits(_message.Message):
    __slots__ = ("team_members", "concurrent_workspaces", "storage_gb")
    TEAM_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    CONCURRENT_WORKSPACES_FIELD_NUMBER: _ClassVar[int]
    STORAGE_GB_FIELD_NUMBER: _ClassVar[int]
    team_members: BillingLimitUsage
    concurrent_workspaces: int
    storage_gb: int
    def __init__(self, team_members: _Optional[_Union[BillingLimitUsage, _Mapping]] = ..., concurrent_workspaces: _Optional[int] = ..., storage_gb: _Optional[int] = ...) -> None: ...

class UsageSummary(_message.Message):
    __slots__ = ("cpu_hours", "memory_gb_hours", "storage_gb_hours")
    CPU_HOURS_FIELD_NUMBER: _ClassVar[int]
    MEMORY_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    STORAGE_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    cpu_hours: float
    memory_gb_hours: float
    storage_gb_hours: float
    def __init__(self, cpu_hours: _Optional[float] = ..., memory_gb_hours: _Optional[float] = ..., storage_gb_hours: _Optional[float] = ...) -> None: ...

class ListInvoicesRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ListInvoicesResponse(_message.Message):
    __slots__ = ("invoices",)
    INVOICES_FIELD_NUMBER: _ClassVar[int]
    invoices: _containers.RepeatedCompositeFieldContainer[Invoice]
    def __init__(self, invoices: _Optional[_Iterable[_Union[Invoice, _Mapping]]] = ...) -> None: ...

class Invoice(_message.Message):
    __slots__ = ("id", "stripe_invoice_id", "status", "amount_due", "amount_paid", "currency", "hosted_invoice_url", "invoice_pdf", "period_start", "period_end", "created_at")
    ID_FIELD_NUMBER: _ClassVar[int]
    STRIPE_INVOICE_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_DUE_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_PAID_FIELD_NUMBER: _ClassVar[int]
    CURRENCY_FIELD_NUMBER: _ClassVar[int]
    HOSTED_INVOICE_URL_FIELD_NUMBER: _ClassVar[int]
    INVOICE_PDF_FIELD_NUMBER: _ClassVar[int]
    PERIOD_START_FIELD_NUMBER: _ClassVar[int]
    PERIOD_END_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    id: str
    stripe_invoice_id: str
    status: str
    amount_due: int
    amount_paid: int
    currency: str
    hosted_invoice_url: str
    invoice_pdf: str
    period_start: _timestamp_pb2.Timestamp
    period_end: _timestamp_pb2.Timestamp
    created_at: _timestamp_pb2.Timestamp
    def __init__(self, id: _Optional[str] = ..., stripe_invoice_id: _Optional[str] = ..., status: _Optional[str] = ..., amount_due: _Optional[int] = ..., amount_paid: _Optional[int] = ..., currency: _Optional[str] = ..., hosted_invoice_url: _Optional[str] = ..., invoice_pdf: _Optional[str] = ..., period_start: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., period_end: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ListBillingEventsRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ListBillingEventsResponse(_message.Message):
    __slots__ = ("events",)
    EVENTS_FIELD_NUMBER: _ClassVar[int]
    events: _containers.RepeatedCompositeFieldContainer[BillingEvent]
    def __init__(self, events: _Optional[_Iterable[_Union[BillingEvent, _Mapping]]] = ...) -> None: ...

class BillingEvent(_message.Message):
    __slots__ = ("id", "event_type", "org_id", "amount_cents", "currency", "stripe_item_id", "metadata", "created_at")
    ID_FIELD_NUMBER: _ClassVar[int]
    EVENT_TYPE_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_CENTS_FIELD_NUMBER: _ClassVar[int]
    CURRENCY_FIELD_NUMBER: _ClassVar[int]
    STRIPE_ITEM_ID_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    id: int
    event_type: str
    org_id: str
    amount_cents: int
    currency: str
    stripe_item_id: str
    metadata: _struct_pb2.Struct
    created_at: _timestamp_pb2.Timestamp
    def __init__(self, id: _Optional[int] = ..., event_type: _Optional[str] = ..., org_id: _Optional[str] = ..., amount_cents: _Optional[int] = ..., currency: _Optional[str] = ..., stripe_item_id: _Optional[str] = ..., metadata: _Optional[_Union[_struct_pb2.Struct, _Mapping]] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetEnvironmentUsageRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class GetEnvironmentUsageResponse(_message.Message):
    __slots__ = ("current_month", "hourly_breakdown", "per_environment")
    CURRENT_MONTH_FIELD_NUMBER: _ClassVar[int]
    HOURLY_BREAKDOWN_FIELD_NUMBER: _ClassVar[int]
    PER_ENVIRONMENT_FIELD_NUMBER: _ClassVar[int]
    current_month: EnvironmentUsageMonth
    hourly_breakdown: _containers.RepeatedCompositeFieldContainer[EnvironmentUsageHour]
    per_environment: _containers.RepeatedCompositeFieldContainer[EnvironmentUsageEntry]
    def __init__(self, current_month: _Optional[_Union[EnvironmentUsageMonth, _Mapping]] = ..., hourly_breakdown: _Optional[_Iterable[_Union[EnvironmentUsageHour, _Mapping]]] = ..., per_environment: _Optional[_Iterable[_Union[EnvironmentUsageEntry, _Mapping]]] = ...) -> None: ...

class EnvironmentUsageMonth(_message.Message):
    __slots__ = ("cpu_hours", "mem_gb_hours", "disk_gb_hours", "cost_cents", "included_cpu_hours", "included_mem_gb_hours", "cost_nano_eur")
    CPU_HOURS_FIELD_NUMBER: _ClassVar[int]
    MEM_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    DISK_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    COST_CENTS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_CPU_HOURS_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_MEM_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    COST_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    cpu_hours: float
    mem_gb_hours: float
    disk_gb_hours: float
    cost_cents: int
    included_cpu_hours: int
    included_mem_gb_hours: int
    cost_nano_eur: int
    def __init__(self, cpu_hours: _Optional[float] = ..., mem_gb_hours: _Optional[float] = ..., disk_gb_hours: _Optional[float] = ..., cost_cents: _Optional[int] = ..., included_cpu_hours: _Optional[int] = ..., included_mem_gb_hours: _Optional[int] = ..., cost_nano_eur: _Optional[int] = ...) -> None: ...

class EnvironmentUsageHour(_message.Message):
    __slots__ = ("hour", "cpu_hours", "mem_gb_hours", "cost_cents", "cost_nano_eur")
    HOUR_FIELD_NUMBER: _ClassVar[int]
    CPU_HOURS_FIELD_NUMBER: _ClassVar[int]
    MEM_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    COST_CENTS_FIELD_NUMBER: _ClassVar[int]
    COST_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    hour: _timestamp_pb2.Timestamp
    cpu_hours: float
    mem_gb_hours: float
    cost_cents: int
    cost_nano_eur: int
    def __init__(self, hour: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., cpu_hours: _Optional[float] = ..., mem_gb_hours: _Optional[float] = ..., cost_cents: _Optional[int] = ..., cost_nano_eur: _Optional[int] = ...) -> None: ...

class EnvironmentUsageEntry(_message.Message):
    __slots__ = ("id", "name", "running_seconds", "cost_cents", "cpu_millicores", "memory_mb", "hourly_cents", "cost_nano_eur", "hourly_nano_eur")
    ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    RUNNING_SECONDS_FIELD_NUMBER: _ClassVar[int]
    COST_CENTS_FIELD_NUMBER: _ClassVar[int]
    CPU_MILLICORES_FIELD_NUMBER: _ClassVar[int]
    MEMORY_MB_FIELD_NUMBER: _ClassVar[int]
    HOURLY_CENTS_FIELD_NUMBER: _ClassVar[int]
    COST_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    HOURLY_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    id: str
    name: str
    running_seconds: int
    cost_cents: int
    cpu_millicores: int
    memory_mb: int
    hourly_cents: int
    cost_nano_eur: int
    hourly_nano_eur: int
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., running_seconds: _Optional[int] = ..., cost_cents: _Optional[int] = ..., cpu_millicores: _Optional[int] = ..., memory_mb: _Optional[int] = ..., hourly_cents: _Optional[int] = ..., cost_nano_eur: _Optional[int] = ..., hourly_nano_eur: _Optional[int] = ...) -> None: ...

class CreateCheckoutSessionRequest(_message.Message):
    __slots__ = ("org_id", "plan", "success_url", "cancel_url")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_URL_FIELD_NUMBER: _ClassVar[int]
    CANCEL_URL_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    plan: str
    success_url: str
    cancel_url: str
    def __init__(self, org_id: _Optional[str] = ..., plan: _Optional[str] = ..., success_url: _Optional[str] = ..., cancel_url: _Optional[str] = ...) -> None: ...

class CreateCheckoutSessionResponse(_message.Message):
    __slots__ = ("checkout_url",)
    CHECKOUT_URL_FIELD_NUMBER: _ClassVar[int]
    checkout_url: str
    def __init__(self, checkout_url: _Optional[str] = ...) -> None: ...

class ReconcilePlanCheckoutSessionRequest(_message.Message):
    __slots__ = ("org_id", "session_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    session_id: str
    def __init__(self, org_id: _Optional[str] = ..., session_id: _Optional[str] = ...) -> None: ...

class ReconcilePlanCheckoutSessionResponse(_message.Message):
    __slots__ = ("plan", "status", "current_period_end", "allowance_granted_nano_usd")
    PLAN_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    CURRENT_PERIOD_END_FIELD_NUMBER: _ClassVar[int]
    ALLOWANCE_GRANTED_NANO_USD_FIELD_NUMBER: _ClassVar[int]
    plan: str
    status: str
    current_period_end: _timestamp_pb2.Timestamp
    allowance_granted_nano_usd: int
    def __init__(self, plan: _Optional[str] = ..., status: _Optional[str] = ..., current_period_end: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., allowance_granted_nano_usd: _Optional[int] = ...) -> None: ...

class ActivatePaygPlanRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ActivatePaygPlanResponse(_message.Message):
    __slots__ = ("plan", "status")
    PLAN_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    plan: str
    status: str
    def __init__(self, plan: _Optional[str] = ..., status: _Optional[str] = ...) -> None: ...

class ReservePlanRequest(_message.Message):
    __slots__ = ("org_id", "plan")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    plan: str
    def __init__(self, org_id: _Optional[str] = ..., plan: _Optional[str] = ...) -> None: ...

class ReservePlanResponse(_message.Message):
    __slots__ = ("pending_plan",)
    PENDING_PLAN_FIELD_NUMBER: _ClassVar[int]
    pending_plan: str
    def __init__(self, pending_plan: _Optional[str] = ...) -> None: ...

class ActivatePendingPlanRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ActivatePendingPlanResponse(_message.Message):
    __slots__ = ("plan", "status", "payment_action_required")
    PLAN_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    PAYMENT_ACTION_REQUIRED_FIELD_NUMBER: _ClassVar[int]
    plan: str
    status: str
    payment_action_required: bool
    def __init__(self, plan: _Optional[str] = ..., status: _Optional[str] = ..., payment_action_required: bool = ...) -> None: ...

class SwitchOrganizationPlanRequest(_message.Message):
    __slots__ = ("org_id", "plan", "success_url", "cancel_url")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_URL_FIELD_NUMBER: _ClassVar[int]
    CANCEL_URL_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    plan: str
    success_url: str
    cancel_url: str
    def __init__(self, org_id: _Optional[str] = ..., plan: _Optional[str] = ..., success_url: _Optional[str] = ..., cancel_url: _Optional[str] = ...) -> None: ...

class SwitchOrganizationPlanResponse(_message.Message):
    __slots__ = ("plan", "status", "checkout_url", "cancel_at_period_end")
    PLAN_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    CHECKOUT_URL_FIELD_NUMBER: _ClassVar[int]
    CANCEL_AT_PERIOD_END_FIELD_NUMBER: _ClassVar[int]
    plan: str
    status: str
    checkout_url: str
    cancel_at_period_end: bool
    def __init__(self, plan: _Optional[str] = ..., status: _Optional[str] = ..., checkout_url: _Optional[str] = ..., cancel_at_period_end: bool = ...) -> None: ...

class CreatePortalSessionRequest(_message.Message):
    __slots__ = ("org_id", "return_url")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    RETURN_URL_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    return_url: str
    def __init__(self, org_id: _Optional[str] = ..., return_url: _Optional[str] = ...) -> None: ...

class CreatePortalSessionResponse(_message.Message):
    __slots__ = ("portal_url",)
    PORTAL_URL_FIELD_NUMBER: _ClassVar[int]
    portal_url: str
    def __init__(self, portal_url: _Optional[str] = ...) -> None: ...

class CreateSetupSessionRequest(_message.Message):
    __slots__ = ("org_id", "success_url", "cancel_url")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SUCCESS_URL_FIELD_NUMBER: _ClassVar[int]
    CANCEL_URL_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    success_url: str
    cancel_url: str
    def __init__(self, org_id: _Optional[str] = ..., success_url: _Optional[str] = ..., cancel_url: _Optional[str] = ...) -> None: ...

class CreateSetupSessionResponse(_message.Message):
    __slots__ = ("checkout_url",)
    CHECKOUT_URL_FIELD_NUMBER: _ClassVar[int]
    checkout_url: str
    def __init__(self, checkout_url: _Optional[str] = ...) -> None: ...
