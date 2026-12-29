from google.protobuf import duration_pb2 as _duration_pb2
from google.protobuf import struct_pb2 as _struct_pb2
from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class FeedbackSender(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    FEEDBACK_SENDER_UNSPECIFIED: _ClassVar[FeedbackSender]
    FEEDBACK_SENDER_SIGNED_IN: _ClassVar[FeedbackSender]
    FEEDBACK_SENDER_ANONYMOUS: _ClassVar[FeedbackSender]
FEEDBACK_SENDER_UNSPECIFIED: FeedbackSender
FEEDBACK_SENDER_SIGNED_IN: FeedbackSender
FEEDBACK_SENDER_ANONYMOUS: FeedbackSender

class GetStatsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class GetStatsResponse(_message.Message):
    __slots__ = ("total_environments", "active_environments", "monthly_cpu_hours", "monthly_memory_gb_hours", "monthly_cost_cents", "monthly_usage_nano_eur")
    TOTAL_ENVIRONMENTS_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_ENVIRONMENTS_FIELD_NUMBER: _ClassVar[int]
    MONTHLY_CPU_HOURS_FIELD_NUMBER: _ClassVar[int]
    MONTHLY_MEMORY_GB_HOURS_FIELD_NUMBER: _ClassVar[int]
    MONTHLY_COST_CENTS_FIELD_NUMBER: _ClassVar[int]
    MONTHLY_USAGE_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    total_environments: int
    active_environments: int
    monthly_cpu_hours: float
    monthly_memory_gb_hours: float
    monthly_cost_cents: int
    monthly_usage_nano_eur: int
    def __init__(self, total_environments: _Optional[int] = ..., active_environments: _Optional[int] = ..., monthly_cpu_hours: _Optional[float] = ..., monthly_memory_gb_hours: _Optional[float] = ..., monthly_cost_cents: _Optional[int] = ..., monthly_usage_nano_eur: _Optional[int] = ...) -> None: ...

class Organization(_message.Message):
    __slots__ = ("id", "name", "slug", "created_at", "billing_plan", "billing_status", "dedicated_cpu", "agent_chat", "automations", "gvisor_environments", "assistant_channels", "tailscale", "artifacts", "rex_hub", "mesh_inbox", "has_payment_method", "credit_balance_nano_eur", "otel_export", "usage_discount_bps", "suspended_at", "suspended_reason", "suspended_by", "abuse_score", "abuse_level", "nested_kvm")
    ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    SLUG_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    BILLING_PLAN_FIELD_NUMBER: _ClassVar[int]
    BILLING_STATUS_FIELD_NUMBER: _ClassVar[int]
    DEDICATED_CPU_FIELD_NUMBER: _ClassVar[int]
    AGENT_CHAT_FIELD_NUMBER: _ClassVar[int]
    AUTOMATIONS_FIELD_NUMBER: _ClassVar[int]
    GVISOR_ENVIRONMENTS_FIELD_NUMBER: _ClassVar[int]
    ASSISTANT_CHANNELS_FIELD_NUMBER: _ClassVar[int]
    TAILSCALE_FIELD_NUMBER: _ClassVar[int]
    ARTIFACTS_FIELD_NUMBER: _ClassVar[int]
    REX_HUB_FIELD_NUMBER: _ClassVar[int]
    MESH_INBOX_FIELD_NUMBER: _ClassVar[int]
    HAS_PAYMENT_METHOD_FIELD_NUMBER: _ClassVar[int]
    CREDIT_BALANCE_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    OTEL_EXPORT_FIELD_NUMBER: _ClassVar[int]
    USAGE_DISCOUNT_BPS_FIELD_NUMBER: _ClassVar[int]
    SUSPENDED_AT_FIELD_NUMBER: _ClassVar[int]
    SUSPENDED_REASON_FIELD_NUMBER: _ClassVar[int]
    SUSPENDED_BY_FIELD_NUMBER: _ClassVar[int]
    ABUSE_SCORE_FIELD_NUMBER: _ClassVar[int]
    ABUSE_LEVEL_FIELD_NUMBER: _ClassVar[int]
    NESTED_KVM_FIELD_NUMBER: _ClassVar[int]
    id: str
    name: str
    slug: str
    created_at: _timestamp_pb2.Timestamp
    billing_plan: str
    billing_status: str
    dedicated_cpu: bool
    agent_chat: bool
    automations: bool
    gvisor_environments: bool
    assistant_channels: bool
    tailscale: bool
    artifacts: bool
    rex_hub: bool
    mesh_inbox: bool
    has_payment_method: bool
    credit_balance_nano_eur: int
    otel_export: bool
    usage_discount_bps: int
    suspended_at: _timestamp_pb2.Timestamp
    suspended_reason: str
    suspended_by: str
    abuse_score: int
    abuse_level: str
    nested_kvm: bool
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., slug: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., billing_plan: _Optional[str] = ..., billing_status: _Optional[str] = ..., dedicated_cpu: bool = ..., agent_chat: bool = ..., automations: bool = ..., gvisor_environments: bool = ..., assistant_channels: bool = ..., tailscale: bool = ..., artifacts: bool = ..., rex_hub: bool = ..., mesh_inbox: bool = ..., has_payment_method: bool = ..., credit_balance_nano_eur: _Optional[int] = ..., otel_export: bool = ..., usage_discount_bps: _Optional[int] = ..., suspended_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., suspended_reason: _Optional[str] = ..., suspended_by: _Optional[str] = ..., abuse_score: _Optional[int] = ..., abuse_level: _Optional[str] = ..., nested_kvm: bool = ...) -> None: ...

class ListOrganizationsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ListOrganizationsResponse(_message.Message):
    __slots__ = ("organizations",)
    ORGANIZATIONS_FIELD_NUMBER: _ClassVar[int]
    organizations: _containers.RepeatedCompositeFieldContainer[Organization]
    def __init__(self, organizations: _Optional[_Iterable[_Union[Organization, _Mapping]]] = ...) -> None: ...

class SandboxCounts(_message.Message):
    __slots__ = ("created", "running", "stopped", "deleted", "failed")
    CREATED_FIELD_NUMBER: _ClassVar[int]
    RUNNING_FIELD_NUMBER: _ClassVar[int]
    STOPPED_FIELD_NUMBER: _ClassVar[int]
    DELETED_FIELD_NUMBER: _ClassVar[int]
    FAILED_FIELD_NUMBER: _ClassVar[int]
    created: int
    running: int
    stopped: int
    deleted: int
    failed: int
    def __init__(self, created: _Optional[int] = ..., running: _Optional[int] = ..., stopped: _Optional[int] = ..., deleted: _Optional[int] = ..., failed: _Optional[int] = ...) -> None: ...

class OrganizationSandboxCounts(_message.Message):
    __slots__ = ("organization_id", "counts", "last_created_at")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    COUNTS_FIELD_NUMBER: _ClassVar[int]
    LAST_CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    counts: SandboxCounts
    last_created_at: _timestamp_pb2.Timestamp
    def __init__(self, organization_id: _Optional[str] = ..., counts: _Optional[_Union[SandboxCounts, _Mapping]] = ..., last_created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ListOrganizationSandboxCountsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ListOrganizationSandboxCountsResponse(_message.Message):
    __slots__ = ("organizations", "totals")
    ORGANIZATIONS_FIELD_NUMBER: _ClassVar[int]
    TOTALS_FIELD_NUMBER: _ClassVar[int]
    organizations: _containers.RepeatedCompositeFieldContainer[OrganizationSandboxCounts]
    totals: SandboxCounts
    def __init__(self, organizations: _Optional[_Iterable[_Union[OrganizationSandboxCounts, _Mapping]]] = ..., totals: _Optional[_Union[SandboxCounts, _Mapping]] = ...) -> None: ...

class ListAuditLogsRequest(_message.Message):
    __slots__ = ("limit", "offset", "action", "severity")
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    OFFSET_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    SEVERITY_FIELD_NUMBER: _ClassVar[int]
    limit: int
    offset: int
    action: str
    severity: str
    def __init__(self, limit: _Optional[int] = ..., offset: _Optional[int] = ..., action: _Optional[str] = ..., severity: _Optional[str] = ...) -> None: ...

class AuditLogEntry(_message.Message):
    __slots__ = ("id", "timestamp", "action", "user_id", "user_email", "ip_address", "user_agent", "metadata", "severity")
    ID_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    USER_EMAIL_FIELD_NUMBER: _ClassVar[int]
    IP_ADDRESS_FIELD_NUMBER: _ClassVar[int]
    USER_AGENT_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    SEVERITY_FIELD_NUMBER: _ClassVar[int]
    id: str
    timestamp: _timestamp_pb2.Timestamp
    action: str
    user_id: str
    user_email: str
    ip_address: str
    user_agent: str
    metadata: _struct_pb2.Struct
    severity: str
    def __init__(self, id: _Optional[str] = ..., timestamp: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., action: _Optional[str] = ..., user_id: _Optional[str] = ..., user_email: _Optional[str] = ..., ip_address: _Optional[str] = ..., user_agent: _Optional[str] = ..., metadata: _Optional[_Union[_struct_pb2.Struct, _Mapping]] = ..., severity: _Optional[str] = ...) -> None: ...

class ListAuditLogsResponse(_message.Message):
    __slots__ = ("audit_logs",)
    AUDIT_LOGS_FIELD_NUMBER: _ClassVar[int]
    audit_logs: _containers.RepeatedCompositeFieldContainer[AuditLogEntry]
    def __init__(self, audit_logs: _Optional[_Iterable[_Union[AuditLogEntry, _Mapping]]] = ...) -> None: ...

class ListFeedbackRequest(_message.Message):
    __slots__ = ("limit", "page_token", "sender")
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    SENDER_FIELD_NUMBER: _ClassVar[int]
    limit: int
    page_token: str
    sender: FeedbackSender
    def __init__(self, limit: _Optional[int] = ..., page_token: _Optional[str] = ..., sender: _Optional[_Union[FeedbackSender, str]] = ...) -> None: ...

class FeedbackEntry(_message.Message):
    __slots__ = ("id", "created_at", "user_id", "user_email", "organization_id", "organization_name", "message", "cli_version", "os", "arch", "placement", "environment_id")
    ID_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    USER_EMAIL_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_NAME_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    CLI_VERSION_FIELD_NUMBER: _ClassVar[int]
    OS_FIELD_NUMBER: _ClassVar[int]
    ARCH_FIELD_NUMBER: _ClassVar[int]
    PLACEMENT_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    id: str
    created_at: _timestamp_pb2.Timestamp
    user_id: str
    user_email: str
    organization_id: str
    organization_name: str
    message: str
    cli_version: str
    os: str
    arch: str
    placement: str
    environment_id: str
    def __init__(self, id: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., user_id: _Optional[str] = ..., user_email: _Optional[str] = ..., organization_id: _Optional[str] = ..., organization_name: _Optional[str] = ..., message: _Optional[str] = ..., cli_version: _Optional[str] = ..., os: _Optional[str] = ..., arch: _Optional[str] = ..., placement: _Optional[str] = ..., environment_id: _Optional[str] = ...) -> None: ...

class ListFeedbackResponse(_message.Message):
    __slots__ = ("feedback", "next_page_token")
    FEEDBACK_FIELD_NUMBER: _ClassVar[int]
    NEXT_PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    feedback: _containers.RepeatedCompositeFieldContainer[FeedbackEntry]
    next_page_token: str
    def __init__(self, feedback: _Optional[_Iterable[_Union[FeedbackEntry, _Mapping]]] = ..., next_page_token: _Optional[str] = ...) -> None: ...

class ListEnvironmentLifecycleJournalRequest(_message.Message):
    __slots__ = ("environment_id", "limit")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    limit: int
    def __init__(self, environment_id: _Optional[str] = ..., limit: _Optional[int] = ...) -> None: ...

class EnvironmentLifecycleJournalEntry(_message.Message):
    __slots__ = ("id", "environment_id", "kind", "actor", "phase", "status", "from_state", "to_state", "checkpoint", "reason", "metadata", "created_at")
    ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    ACTOR_FIELD_NUMBER: _ClassVar[int]
    PHASE_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    FROM_STATE_FIELD_NUMBER: _ClassVar[int]
    TO_STATE_FIELD_NUMBER: _ClassVar[int]
    CHECKPOINT_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    id: str
    environment_id: str
    kind: str
    actor: str
    phase: str
    status: str
    from_state: str
    to_state: str
    checkpoint: str
    reason: str
    metadata: _struct_pb2.Value
    created_at: _timestamp_pb2.Timestamp
    def __init__(self, id: _Optional[str] = ..., environment_id: _Optional[str] = ..., kind: _Optional[str] = ..., actor: _Optional[str] = ..., phase: _Optional[str] = ..., status: _Optional[str] = ..., from_state: _Optional[str] = ..., to_state: _Optional[str] = ..., checkpoint: _Optional[str] = ..., reason: _Optional[str] = ..., metadata: _Optional[_Union[_struct_pb2.Value, _Mapping]] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ListEnvironmentLifecycleJournalResponse(_message.Message):
    __slots__ = ("entries",)
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    entries: _containers.RepeatedCompositeFieldContainer[EnvironmentLifecycleJournalEntry]
    def __init__(self, entries: _Optional[_Iterable[_Union[EnvironmentLifecycleJournalEntry, _Mapping]]] = ...) -> None: ...

class GetEnvironmentStartupSummaryRequest(_message.Message):
    __slots__ = ("window",)
    WINDOW_FIELD_NUMBER: _ClassVar[int]
    window: _duration_pb2.Duration
    def __init__(self, window: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ...) -> None: ...

class StartupPhaseSummary(_message.Message):
    __slots__ = ("phase", "sample_count", "p50", "p95")
    PHASE_FIELD_NUMBER: _ClassVar[int]
    SAMPLE_COUNT_FIELD_NUMBER: _ClassVar[int]
    P50_FIELD_NUMBER: _ClassVar[int]
    P95_FIELD_NUMBER: _ClassVar[int]
    phase: str
    sample_count: int
    p50: _duration_pb2.Duration
    p95: _duration_pb2.Duration
    def __init__(self, phase: _Optional[str] = ..., sample_count: _Optional[int] = ..., p50: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., p95: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ...) -> None: ...

class GetEnvironmentStartupSummaryResponse(_message.Message):
    __slots__ = ("generated_at", "window", "starting_backlog_count", "starting_backlog_over_5m_count", "starting_backlog_over_10m_count", "running_without_access_ready_count", "phase_durations")
    GENERATED_AT_FIELD_NUMBER: _ClassVar[int]
    WINDOW_FIELD_NUMBER: _ClassVar[int]
    STARTING_BACKLOG_COUNT_FIELD_NUMBER: _ClassVar[int]
    STARTING_BACKLOG_OVER_5M_COUNT_FIELD_NUMBER: _ClassVar[int]
    STARTING_BACKLOG_OVER_10M_COUNT_FIELD_NUMBER: _ClassVar[int]
    RUNNING_WITHOUT_ACCESS_READY_COUNT_FIELD_NUMBER: _ClassVar[int]
    PHASE_DURATIONS_FIELD_NUMBER: _ClassVar[int]
    generated_at: _timestamp_pb2.Timestamp
    window: _duration_pb2.Duration
    starting_backlog_count: int
    starting_backlog_over_5m_count: int
    starting_backlog_over_10m_count: int
    running_without_access_ready_count: int
    phase_durations: _containers.RepeatedCompositeFieldContainer[StartupPhaseSummary]
    def __init__(self, generated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., window: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., starting_backlog_count: _Optional[int] = ..., starting_backlog_over_5m_count: _Optional[int] = ..., starting_backlog_over_10m_count: _Optional[int] = ..., running_without_access_ready_count: _Optional[int] = ..., phase_durations: _Optional[_Iterable[_Union[StartupPhaseSummary, _Mapping]]] = ...) -> None: ...

class GetEnvironmentStartupTimingsRequest(_message.Message):
    __slots__ = ("environment_id",)
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    def __init__(self, environment_id: _Optional[str] = ...) -> None: ...

class EnvironmentStartupTiming(_message.Message):
    __slots__ = ("phase", "status", "message", "duration", "metadata", "created_at")
    PHASE_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    DURATION_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    phase: str
    status: str
    message: str
    duration: _duration_pb2.Duration
    metadata: _struct_pb2.Value
    created_at: _timestamp_pb2.Timestamp
    def __init__(self, phase: _Optional[str] = ..., status: _Optional[str] = ..., message: _Optional[str] = ..., duration: _Optional[_Union[_duration_pb2.Duration, _Mapping]] = ..., metadata: _Optional[_Union[_struct_pb2.Value, _Mapping]] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetEnvironmentStartupTimingsResponse(_message.Message):
    __slots__ = ("environment_id", "created_at", "timings")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    TIMINGS_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    created_at: _timestamp_pb2.Timestamp
    timings: _containers.RepeatedCompositeFieldContainer[EnvironmentStartupTiming]
    def __init__(self, environment_id: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., timings: _Optional[_Iterable[_Union[EnvironmentStartupTiming, _Mapping]]] = ...) -> None: ...

class EnvironmentQuota(_message.Message):
    __slots__ = ("max_concurrent_environments", "max_concurrent_sandbox", "max_cpu_millicores", "max_memory_mb")
    MAX_CONCURRENT_ENVIRONMENTS_FIELD_NUMBER: _ClassVar[int]
    MAX_CONCURRENT_SANDBOX_FIELD_NUMBER: _ClassVar[int]
    MAX_CPU_MILLICORES_FIELD_NUMBER: _ClassVar[int]
    MAX_MEMORY_MB_FIELD_NUMBER: _ClassVar[int]
    max_concurrent_environments: int
    max_concurrent_sandbox: int
    max_cpu_millicores: int
    max_memory_mb: int
    def __init__(self, max_concurrent_environments: _Optional[int] = ..., max_concurrent_sandbox: _Optional[int] = ..., max_cpu_millicores: _Optional[int] = ..., max_memory_mb: _Optional[int] = ...) -> None: ...

class GetOrganizationEnvironmentQuotaRequest(_message.Message):
    __slots__ = ("organization_id",)
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    def __init__(self, organization_id: _Optional[str] = ...) -> None: ...

class GetOrganizationEnvironmentQuotaResponse(_message.Message):
    __slots__ = ("organization_id", "explicit", "effective")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    EXPLICIT_FIELD_NUMBER: _ClassVar[int]
    EFFECTIVE_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    explicit: EnvironmentQuota
    effective: EnvironmentQuota
    def __init__(self, organization_id: _Optional[str] = ..., explicit: _Optional[_Union[EnvironmentQuota, _Mapping]] = ..., effective: _Optional[_Union[EnvironmentQuota, _Mapping]] = ...) -> None: ...

class SetOrganizationEnvironmentQuotaRequest(_message.Message):
    __slots__ = ("organization_id", "quota")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    QUOTA_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    quota: EnvironmentQuota
    def __init__(self, organization_id: _Optional[str] = ..., quota: _Optional[_Union[EnvironmentQuota, _Mapping]] = ...) -> None: ...

class SetOrganizationEnvironmentQuotaResponse(_message.Message):
    __slots__ = ("organization_id", "quota")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    QUOTA_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    quota: EnvironmentQuota
    def __init__(self, organization_id: _Optional[str] = ..., quota: _Optional[_Union[EnvironmentQuota, _Mapping]] = ...) -> None: ...

class ClearOrganizationEnvironmentQuotaRequest(_message.Message):
    __slots__ = ("organization_id",)
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    def __init__(self, organization_id: _Optional[str] = ...) -> None: ...

class ClearOrganizationEnvironmentQuotaResponse(_message.Message):
    __slots__ = ("organization_id", "cleared")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    CLEARED_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    cleared: bool
    def __init__(self, organization_id: _Optional[str] = ..., cleared: bool = ...) -> None: ...

class GetOrganizationOverviewRequest(_message.Message):
    __slots__ = ("organization_id",)
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    def __init__(self, organization_id: _Optional[str] = ...) -> None: ...

class OrganizationMember(_message.Message):
    __slots__ = ("user_id", "email", "role", "joined_at")
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    JOINED_AT_FIELD_NUMBER: _ClassVar[int]
    user_id: str
    email: str
    role: str
    joined_at: _timestamp_pb2.Timestamp
    def __init__(self, user_id: _Optional[str] = ..., email: _Optional[str] = ..., role: _Optional[str] = ..., joined_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class OrganizationSubscription(_message.Message):
    __slots__ = ("kind", "plan", "status", "updated_at")
    KIND_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    kind: str
    plan: str
    status: str
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, kind: _Optional[str] = ..., plan: _Optional[str] = ..., status: _Optional[str] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class OrganizationBilling(_message.Message):
    __slots__ = ("billing_plan", "billing_status", "billing_exempt", "effective_plan", "subscriptions", "rate_card", "credit_balance_nano_eur", "recent_credit", "auto_top_up_enabled", "auto_top_up_cents", "has_active_stripe_subscription", "usage_discount_bps")
    BILLING_PLAN_FIELD_NUMBER: _ClassVar[int]
    BILLING_STATUS_FIELD_NUMBER: _ClassVar[int]
    BILLING_EXEMPT_FIELD_NUMBER: _ClassVar[int]
    EFFECTIVE_PLAN_FIELD_NUMBER: _ClassVar[int]
    SUBSCRIPTIONS_FIELD_NUMBER: _ClassVar[int]
    RATE_CARD_FIELD_NUMBER: _ClassVar[int]
    CREDIT_BALANCE_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    RECENT_CREDIT_FIELD_NUMBER: _ClassVar[int]
    AUTO_TOP_UP_ENABLED_FIELD_NUMBER: _ClassVar[int]
    AUTO_TOP_UP_CENTS_FIELD_NUMBER: _ClassVar[int]
    HAS_ACTIVE_STRIPE_SUBSCRIPTION_FIELD_NUMBER: _ClassVar[int]
    USAGE_DISCOUNT_BPS_FIELD_NUMBER: _ClassVar[int]
    billing_plan: str
    billing_status: str
    billing_exempt: bool
    effective_plan: str
    subscriptions: _containers.RepeatedCompositeFieldContainer[OrganizationSubscription]
    rate_card: str
    credit_balance_nano_eur: int
    recent_credit: _containers.RepeatedCompositeFieldContainer[CreditLedgerEntry]
    auto_top_up_enabled: bool
    auto_top_up_cents: int
    has_active_stripe_subscription: bool
    usage_discount_bps: int
    def __init__(self, billing_plan: _Optional[str] = ..., billing_status: _Optional[str] = ..., billing_exempt: bool = ..., effective_plan: _Optional[str] = ..., subscriptions: _Optional[_Iterable[_Union[OrganizationSubscription, _Mapping]]] = ..., rate_card: _Optional[str] = ..., credit_balance_nano_eur: _Optional[int] = ..., recent_credit: _Optional[_Iterable[_Union[CreditLedgerEntry, _Mapping]]] = ..., auto_top_up_enabled: bool = ..., auto_top_up_cents: _Optional[int] = ..., has_active_stripe_subscription: bool = ..., usage_discount_bps: _Optional[int] = ...) -> None: ...

class CreditLedgerEntry(_message.Message):
    __slots__ = ("kind", "amount_nano_eur", "created_at", "reason", "actor_user_id")
    KIND_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    ACTOR_USER_ID_FIELD_NUMBER: _ClassVar[int]
    kind: str
    amount_nano_eur: int
    created_at: _timestamp_pb2.Timestamp
    reason: str
    actor_user_id: str
    def __init__(self, kind: _Optional[str] = ..., amount_nano_eur: _Optional[int] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., reason: _Optional[str] = ..., actor_user_id: _Optional[str] = ...) -> None: ...

class OrganizationEnvironmentUsage(_message.Message):
    __slots__ = ("active_environments", "active_sandboxes", "cpu_millicores", "memory_mb")
    ACTIVE_ENVIRONMENTS_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    CPU_MILLICORES_FIELD_NUMBER: _ClassVar[int]
    MEMORY_MB_FIELD_NUMBER: _ClassVar[int]
    active_environments: int
    active_sandboxes: int
    cpu_millicores: int
    memory_mb: int
    def __init__(self, active_environments: _Optional[int] = ..., active_sandboxes: _Optional[int] = ..., cpu_millicores: _Optional[int] = ..., memory_mb: _Optional[int] = ...) -> None: ...

class OrganizationApiKey(_message.Message):
    __slots__ = ("name", "created_at", "last_used_at", "disabled", "expires_at")
    NAME_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    LAST_USED_AT_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    name: str
    created_at: _timestamp_pb2.Timestamp
    last_used_at: _timestamp_pb2.Timestamp
    disabled: bool
    expires_at: _timestamp_pb2.Timestamp
    def __init__(self, name: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., last_used_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., disabled: bool = ..., expires_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetOrganizationOverviewResponse(_message.Message):
    __slots__ = ("organization", "members", "billing", "quota", "usage", "api_keys", "abuse_signals")
    ORGANIZATION_FIELD_NUMBER: _ClassVar[int]
    MEMBERS_FIELD_NUMBER: _ClassVar[int]
    BILLING_FIELD_NUMBER: _ClassVar[int]
    QUOTA_FIELD_NUMBER: _ClassVar[int]
    USAGE_FIELD_NUMBER: _ClassVar[int]
    API_KEYS_FIELD_NUMBER: _ClassVar[int]
    ABUSE_SIGNALS_FIELD_NUMBER: _ClassVar[int]
    organization: Organization
    members: _containers.RepeatedCompositeFieldContainer[OrganizationMember]
    billing: OrganizationBilling
    quota: GetOrganizationEnvironmentQuotaResponse
    usage: OrganizationEnvironmentUsage
    api_keys: _containers.RepeatedCompositeFieldContainer[OrganizationApiKey]
    abuse_signals: OrganizationAbuseSignals
    def __init__(self, organization: _Optional[_Union[Organization, _Mapping]] = ..., members: _Optional[_Iterable[_Union[OrganizationMember, _Mapping]]] = ..., billing: _Optional[_Union[OrganizationBilling, _Mapping]] = ..., quota: _Optional[_Union[GetOrganizationEnvironmentQuotaResponse, _Mapping]] = ..., usage: _Optional[_Union[OrganizationEnvironmentUsage, _Mapping]] = ..., api_keys: _Optional[_Iterable[_Union[OrganizationApiKey, _Mapping]]] = ..., abuse_signals: _Optional[_Union[OrganizationAbuseSignals, _Mapping]] = ...) -> None: ...

class AbuseSignalItem(_message.Message):
    __slots__ = ("code", "label", "severity", "count", "detail")
    CODE_FIELD_NUMBER: _ClassVar[int]
    LABEL_FIELD_NUMBER: _ClassVar[int]
    SEVERITY_FIELD_NUMBER: _ClassVar[int]
    COUNT_FIELD_NUMBER: _ClassVar[int]
    DETAIL_FIELD_NUMBER: _ClassVar[int]
    code: str
    label: str
    severity: str
    count: int
    detail: str
    def __init__(self, code: _Optional[str] = ..., label: _Optional[str] = ..., severity: _Optional[str] = ..., count: _Optional[int] = ..., detail: _Optional[str] = ...) -> None: ...

class OrganizationAbuseSignals(_message.Message):
    __slots__ = ("score", "level", "egress_refusals_24h", "anti_abuse_signals_24h", "rate_limit_bursts_24h", "failed_sandboxes_24h", "signals", "evaluated_at")
    SCORE_FIELD_NUMBER: _ClassVar[int]
    LEVEL_FIELD_NUMBER: _ClassVar[int]
    EGRESS_REFUSALS_24H_FIELD_NUMBER: _ClassVar[int]
    ANTI_ABUSE_SIGNALS_24H_FIELD_NUMBER: _ClassVar[int]
    RATE_LIMIT_BURSTS_24H_FIELD_NUMBER: _ClassVar[int]
    FAILED_SANDBOXES_24H_FIELD_NUMBER: _ClassVar[int]
    SIGNALS_FIELD_NUMBER: _ClassVar[int]
    EVALUATED_AT_FIELD_NUMBER: _ClassVar[int]
    score: int
    level: str
    egress_refusals_24h: int
    anti_abuse_signals_24h: int
    rate_limit_bursts_24h: int
    failed_sandboxes_24h: int
    signals: _containers.RepeatedCompositeFieldContainer[AbuseSignalItem]
    evaluated_at: _timestamp_pb2.Timestamp
    def __init__(self, score: _Optional[int] = ..., level: _Optional[str] = ..., egress_refusals_24h: _Optional[int] = ..., anti_abuse_signals_24h: _Optional[int] = ..., rate_limit_bursts_24h: _Optional[int] = ..., failed_sandboxes_24h: _Optional[int] = ..., signals: _Optional[_Iterable[_Union[AbuseSignalItem, _Mapping]]] = ..., evaluated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetDefaultEnvironmentQuotaRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class GetDefaultEnvironmentQuotaResponse(_message.Message):
    __slots__ = ("quota", "stored")
    QUOTA_FIELD_NUMBER: _ClassVar[int]
    STORED_FIELD_NUMBER: _ClassVar[int]
    quota: EnvironmentQuota
    stored: bool
    def __init__(self, quota: _Optional[_Union[EnvironmentQuota, _Mapping]] = ..., stored: bool = ...) -> None: ...

class SetDefaultEnvironmentQuotaRequest(_message.Message):
    __slots__ = ("quota",)
    QUOTA_FIELD_NUMBER: _ClassVar[int]
    quota: EnvironmentQuota
    def __init__(self, quota: _Optional[_Union[EnvironmentQuota, _Mapping]] = ...) -> None: ...

class SetDefaultEnvironmentQuotaResponse(_message.Message):
    __slots__ = ("quota",)
    QUOTA_FIELD_NUMBER: _ClassVar[int]
    quota: EnvironmentQuota
    def __init__(self, quota: _Optional[_Union[EnvironmentQuota, _Mapping]] = ...) -> None: ...

class SetOrganizationRateCardRequest(_message.Message):
    __slots__ = ("organization_id", "rate_card")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    RATE_CARD_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    rate_card: str
    def __init__(self, organization_id: _Optional[str] = ..., rate_card: _Optional[str] = ...) -> None: ...

class SetOrganizationRateCardResponse(_message.Message):
    __slots__ = ("organization_id", "rate_card", "previous_rate_card")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    RATE_CARD_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_RATE_CARD_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    rate_card: str
    previous_rate_card: str
    def __init__(self, organization_id: _Optional[str] = ..., rate_card: _Optional[str] = ..., previous_rate_card: _Optional[str] = ...) -> None: ...

class SetOrganizationUsageDiscountRequest(_message.Message):
    __slots__ = ("organization_id", "discount_bps")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    DISCOUNT_BPS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    discount_bps: int
    def __init__(self, organization_id: _Optional[str] = ..., discount_bps: _Optional[int] = ...) -> None: ...

class SetOrganizationUsageDiscountResponse(_message.Message):
    __slots__ = ("organization_id", "discount_bps", "previous_discount_bps")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    DISCOUNT_BPS_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_DISCOUNT_BPS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    discount_bps: int
    previous_discount_bps: int
    def __init__(self, organization_id: _Optional[str] = ..., discount_bps: _Optional[int] = ..., previous_discount_bps: _Optional[int] = ...) -> None: ...

class SetOrganizationBillingPlanRequest(_message.Message):
    __slots__ = ("organization_id", "plan")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    plan: str
    def __init__(self, organization_id: _Optional[str] = ..., plan: _Optional[str] = ...) -> None: ...

class SetOrganizationBillingPlanResponse(_message.Message):
    __slots__ = ("organization_id", "plan", "previous_plan")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    PLAN_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_PLAN_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    plan: str
    previous_plan: str
    def __init__(self, organization_id: _Optional[str] = ..., plan: _Optional[str] = ..., previous_plan: _Optional[str] = ...) -> None: ...

class GetClusterCapacityRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class GetClusterCapacityResponse(_message.Message):
    __slots__ = ("nodes", "unplaced_sandboxes", "prometheus_configured", "hibernated_sandboxes", "stopped_sandboxes", "subsystems")
    NODES_FIELD_NUMBER: _ClassVar[int]
    UNPLACED_SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    PROMETHEUS_CONFIGURED_FIELD_NUMBER: _ClassVar[int]
    HIBERNATED_SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    STOPPED_SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    SUBSYSTEMS_FIELD_NUMBER: _ClassVar[int]
    nodes: _containers.RepeatedCompositeFieldContainer[NodeCapacity]
    unplaced_sandboxes: int
    prometheus_configured: bool
    hibernated_sandboxes: int
    stopped_sandboxes: int
    subsystems: FleetSubsystemHealth
    def __init__(self, nodes: _Optional[_Iterable[_Union[NodeCapacity, _Mapping]]] = ..., unplaced_sandboxes: _Optional[int] = ..., prometheus_configured: bool = ..., hibernated_sandboxes: _Optional[int] = ..., stopped_sandboxes: _Optional[int] = ..., subsystems: _Optional[_Union[FleetSubsystemHealth, _Mapping]] = ...) -> None: ...

class NodeCapacity(_message.Message):
    __slots__ = ("name", "schedulable", "allocatable_cpu_millicores", "allocatable_memory_bytes", "allocatable_pods", "reserved", "used", "sandboxes", "idle_warm_members", "fits", "telemetry", "capabilities")
    NAME_FIELD_NUMBER: _ClassVar[int]
    SCHEDULABLE_FIELD_NUMBER: _ClassVar[int]
    ALLOCATABLE_CPU_MILLICORES_FIELD_NUMBER: _ClassVar[int]
    ALLOCATABLE_MEMORY_BYTES_FIELD_NUMBER: _ClassVar[int]
    ALLOCATABLE_PODS_FIELD_NUMBER: _ClassVar[int]
    RESERVED_FIELD_NUMBER: _ClassVar[int]
    USED_FIELD_NUMBER: _ClassVar[int]
    SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    IDLE_WARM_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    FITS_FIELD_NUMBER: _ClassVar[int]
    TELEMETRY_FIELD_NUMBER: _ClassVar[int]
    CAPABILITIES_FIELD_NUMBER: _ClassVar[int]
    name: str
    schedulable: bool
    allocatable_cpu_millicores: int
    allocatable_memory_bytes: int
    allocatable_pods: int
    reserved: NodeReservedCapacity
    used: NodeUsedCapacity
    sandboxes: int
    idle_warm_members: int
    fits: _containers.RepeatedCompositeFieldContainer[ShapeFit]
    telemetry: NodeHealthTelemetry
    capabilities: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, name: _Optional[str] = ..., schedulable: bool = ..., allocatable_cpu_millicores: _Optional[int] = ..., allocatable_memory_bytes: _Optional[int] = ..., allocatable_pods: _Optional[int] = ..., reserved: _Optional[_Union[NodeReservedCapacity, _Mapping]] = ..., used: _Optional[_Union[NodeUsedCapacity, _Mapping]] = ..., sandboxes: _Optional[int] = ..., idle_warm_members: _Optional[int] = ..., fits: _Optional[_Iterable[_Union[ShapeFit, _Mapping]]] = ..., telemetry: _Optional[_Union[NodeHealthTelemetry, _Mapping]] = ..., capabilities: _Optional[_Iterable[str]] = ...) -> None: ...

class NodeHealthTelemetry(_message.Message):
    __slots__ = ("psi_cpu_waiting_pct", "psi_memory_waiting_pct", "psi_io_waiting_pct", "nvme_disk_used_pct", "nvme_io_mbps", "nvme_queue_depth", "nvme_wear_pct")
    PSI_CPU_WAITING_PCT_FIELD_NUMBER: _ClassVar[int]
    PSI_MEMORY_WAITING_PCT_FIELD_NUMBER: _ClassVar[int]
    PSI_IO_WAITING_PCT_FIELD_NUMBER: _ClassVar[int]
    NVME_DISK_USED_PCT_FIELD_NUMBER: _ClassVar[int]
    NVME_IO_MBPS_FIELD_NUMBER: _ClassVar[int]
    NVME_QUEUE_DEPTH_FIELD_NUMBER: _ClassVar[int]
    NVME_WEAR_PCT_FIELD_NUMBER: _ClassVar[int]
    psi_cpu_waiting_pct: float
    psi_memory_waiting_pct: float
    psi_io_waiting_pct: float
    nvme_disk_used_pct: float
    nvme_io_mbps: float
    nvme_queue_depth: float
    nvme_wear_pct: float
    def __init__(self, psi_cpu_waiting_pct: _Optional[float] = ..., psi_memory_waiting_pct: _Optional[float] = ..., psi_io_waiting_pct: _Optional[float] = ..., nvme_disk_used_pct: _Optional[float] = ..., nvme_io_mbps: _Optional[float] = ..., nvme_queue_depth: _Optional[float] = ..., nvme_wear_pct: _Optional[float] = ...) -> None: ...

class FleetSubsystemHealth(_message.Message):
    __slots__ = ("warm_pool_hit_rate_pct", "warm_pool_controller_ready", "networkpolicy_canary_ready", "networkpolicy_canary_desired", "networkpolicy_canary_age_seconds", "sandbox_floor_canary_ready", "sandbox_floor_canary_total", "cilium_drops_per_second", "cilium_bpf_map_pressure_pct", "tap_ebpf_drops_5m")
    WARM_POOL_HIT_RATE_PCT_FIELD_NUMBER: _ClassVar[int]
    WARM_POOL_CONTROLLER_READY_FIELD_NUMBER: _ClassVar[int]
    NETWORKPOLICY_CANARY_READY_FIELD_NUMBER: _ClassVar[int]
    NETWORKPOLICY_CANARY_DESIRED_FIELD_NUMBER: _ClassVar[int]
    NETWORKPOLICY_CANARY_AGE_SECONDS_FIELD_NUMBER: _ClassVar[int]
    SANDBOX_FLOOR_CANARY_READY_FIELD_NUMBER: _ClassVar[int]
    SANDBOX_FLOOR_CANARY_TOTAL_FIELD_NUMBER: _ClassVar[int]
    CILIUM_DROPS_PER_SECOND_FIELD_NUMBER: _ClassVar[int]
    CILIUM_BPF_MAP_PRESSURE_PCT_FIELD_NUMBER: _ClassVar[int]
    TAP_EBPF_DROPS_5M_FIELD_NUMBER: _ClassVar[int]
    warm_pool_hit_rate_pct: float
    warm_pool_controller_ready: bool
    networkpolicy_canary_ready: int
    networkpolicy_canary_desired: int
    networkpolicy_canary_age_seconds: int
    sandbox_floor_canary_ready: int
    sandbox_floor_canary_total: int
    cilium_drops_per_second: float
    cilium_bpf_map_pressure_pct: float
    tap_ebpf_drops_5m: float
    def __init__(self, warm_pool_hit_rate_pct: _Optional[float] = ..., warm_pool_controller_ready: bool = ..., networkpolicy_canary_ready: _Optional[int] = ..., networkpolicy_canary_desired: _Optional[int] = ..., networkpolicy_canary_age_seconds: _Optional[int] = ..., sandbox_floor_canary_ready: _Optional[int] = ..., sandbox_floor_canary_total: _Optional[int] = ..., cilium_drops_per_second: _Optional[float] = ..., cilium_bpf_map_pressure_pct: _Optional[float] = ..., tap_ebpf_drops_5m: _Optional[float] = ...) -> None: ...

class NodeReservedCapacity(_message.Message):
    __slots__ = ("cpu_millicores", "memory_bytes", "pods", "read_at")
    CPU_MILLICORES_FIELD_NUMBER: _ClassVar[int]
    MEMORY_BYTES_FIELD_NUMBER: _ClassVar[int]
    PODS_FIELD_NUMBER: _ClassVar[int]
    READ_AT_FIELD_NUMBER: _ClassVar[int]
    cpu_millicores: int
    memory_bytes: int
    pods: int
    read_at: _timestamp_pb2.Timestamp
    def __init__(self, cpu_millicores: _Optional[int] = ..., memory_bytes: _Optional[int] = ..., pods: _Optional[int] = ..., read_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class NodeUsedCapacity(_message.Message):
    __slots__ = ("cpu_millicores", "memory_bytes", "read_at")
    CPU_MILLICORES_FIELD_NUMBER: _ClassVar[int]
    MEMORY_BYTES_FIELD_NUMBER: _ClassVar[int]
    READ_AT_FIELD_NUMBER: _ClassVar[int]
    cpu_millicores: int
    memory_bytes: int
    read_at: _timestamp_pb2.Timestamp
    def __init__(self, cpu_millicores: _Optional[int] = ..., memory_bytes: _Optional[int] = ..., read_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ShapeFit(_message.Message):
    __slots__ = ("shape", "more", "limit")
    SHAPE_FIELD_NUMBER: _ClassVar[int]
    MORE_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    shape: str
    more: int
    limit: str
    def __init__(self, shape: _Optional[str] = ..., more: _Optional[int] = ..., limit: _Optional[str] = ...) -> None: ...

class SetOrganizationDedicatedCpuRequest(_message.Message):
    __slots__ = ("organization_id", "dedicated_cpu")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    DEDICATED_CPU_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    dedicated_cpu: bool
    def __init__(self, organization_id: _Optional[str] = ..., dedicated_cpu: bool = ...) -> None: ...

class SetOrganizationDedicatedCpuResponse(_message.Message):
    __slots__ = ("organization_id", "dedicated_cpu", "previous_dedicated_cpu")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    DEDICATED_CPU_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_DEDICATED_CPU_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    dedicated_cpu: bool
    previous_dedicated_cpu: bool
    def __init__(self, organization_id: _Optional[str] = ..., dedicated_cpu: bool = ..., previous_dedicated_cpu: bool = ...) -> None: ...

class SetOrganizationAgentChatRequest(_message.Message):
    __slots__ = ("organization_id", "agent_chat")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    AGENT_CHAT_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    agent_chat: bool
    def __init__(self, organization_id: _Optional[str] = ..., agent_chat: bool = ...) -> None: ...

class SetOrganizationAgentChatResponse(_message.Message):
    __slots__ = ("organization_id", "agent_chat", "previous_agent_chat")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    AGENT_CHAT_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_AGENT_CHAT_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    agent_chat: bool
    previous_agent_chat: bool
    def __init__(self, organization_id: _Optional[str] = ..., agent_chat: bool = ..., previous_agent_chat: bool = ...) -> None: ...

class SetOrganizationAutomationsRequest(_message.Message):
    __slots__ = ("organization_id", "automations")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATIONS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    automations: bool
    def __init__(self, organization_id: _Optional[str] = ..., automations: bool = ...) -> None: ...

class SetOrganizationAutomationsResponse(_message.Message):
    __slots__ = ("organization_id", "automations", "previous_automations")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATIONS_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_AUTOMATIONS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    automations: bool
    previous_automations: bool
    def __init__(self, organization_id: _Optional[str] = ..., automations: bool = ..., previous_automations: bool = ...) -> None: ...

class SetOrganizationGvisorEnvironmentsRequest(_message.Message):
    __slots__ = ("organization_id", "gvisor_environments")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    GVISOR_ENVIRONMENTS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    gvisor_environments: bool
    def __init__(self, organization_id: _Optional[str] = ..., gvisor_environments: bool = ...) -> None: ...

class SetOrganizationGvisorEnvironmentsResponse(_message.Message):
    __slots__ = ("organization_id", "gvisor_environments", "previous_gvisor_environments")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    GVISOR_ENVIRONMENTS_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_GVISOR_ENVIRONMENTS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    gvisor_environments: bool
    previous_gvisor_environments: bool
    def __init__(self, organization_id: _Optional[str] = ..., gvisor_environments: bool = ..., previous_gvisor_environments: bool = ...) -> None: ...

class SetOrganizationAssistantChannelsRequest(_message.Message):
    __slots__ = ("organization_id", "assistant_channels")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    ASSISTANT_CHANNELS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    assistant_channels: bool
    def __init__(self, organization_id: _Optional[str] = ..., assistant_channels: bool = ...) -> None: ...

class SetOrganizationAssistantChannelsResponse(_message.Message):
    __slots__ = ("organization_id", "assistant_channels", "previous_assistant_channels")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    ASSISTANT_CHANNELS_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_ASSISTANT_CHANNELS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    assistant_channels: bool
    previous_assistant_channels: bool
    def __init__(self, organization_id: _Optional[str] = ..., assistant_channels: bool = ..., previous_assistant_channels: bool = ...) -> None: ...

class SetOrganizationTailscaleRequest(_message.Message):
    __slots__ = ("organization_id", "tailscale")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    TAILSCALE_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    tailscale: bool
    def __init__(self, organization_id: _Optional[str] = ..., tailscale: bool = ...) -> None: ...

class SetOrganizationTailscaleResponse(_message.Message):
    __slots__ = ("organization_id", "tailscale", "previous_tailscale")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    TAILSCALE_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_TAILSCALE_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    tailscale: bool
    previous_tailscale: bool
    def __init__(self, organization_id: _Optional[str] = ..., tailscale: bool = ..., previous_tailscale: bool = ...) -> None: ...

class SetOrganizationArtifactsRequest(_message.Message):
    __slots__ = ("organization_id", "artifacts")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    ARTIFACTS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    artifacts: bool
    def __init__(self, organization_id: _Optional[str] = ..., artifacts: bool = ...) -> None: ...

class SetOrganizationArtifactsResponse(_message.Message):
    __slots__ = ("organization_id", "artifacts", "previous_artifacts")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    ARTIFACTS_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_ARTIFACTS_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    artifacts: bool
    previous_artifacts: bool
    def __init__(self, organization_id: _Optional[str] = ..., artifacts: bool = ..., previous_artifacts: bool = ...) -> None: ...

class SetOrganizationRexHubRequest(_message.Message):
    __slots__ = ("organization_id", "rex_hub")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    REX_HUB_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    rex_hub: bool
    def __init__(self, organization_id: _Optional[str] = ..., rex_hub: bool = ...) -> None: ...

class SetOrganizationRexHubResponse(_message.Message):
    __slots__ = ("organization_id", "rex_hub", "previous_rex_hub")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    REX_HUB_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_REX_HUB_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    rex_hub: bool
    previous_rex_hub: bool
    def __init__(self, organization_id: _Optional[str] = ..., rex_hub: bool = ..., previous_rex_hub: bool = ...) -> None: ...

class SetOrganizationMeshInboxRequest(_message.Message):
    __slots__ = ("organization_id", "mesh_inbox")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    MESH_INBOX_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    mesh_inbox: bool
    def __init__(self, organization_id: _Optional[str] = ..., mesh_inbox: bool = ...) -> None: ...

class SetOrganizationMeshInboxResponse(_message.Message):
    __slots__ = ("organization_id", "mesh_inbox", "previous_mesh_inbox")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    MESH_INBOX_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_MESH_INBOX_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    mesh_inbox: bool
    previous_mesh_inbox: bool
    def __init__(self, organization_id: _Optional[str] = ..., mesh_inbox: bool = ..., previous_mesh_inbox: bool = ...) -> None: ...

class SetOrganizationOtelExportRequest(_message.Message):
    __slots__ = ("organization_id", "otel_export")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    OTEL_EXPORT_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    otel_export: bool
    def __init__(self, organization_id: _Optional[str] = ..., otel_export: bool = ...) -> None: ...

class SetOrganizationOtelExportResponse(_message.Message):
    __slots__ = ("organization_id", "otel_export", "previous_otel_export")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    OTEL_EXPORT_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_OTEL_EXPORT_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    otel_export: bool
    previous_otel_export: bool
    def __init__(self, organization_id: _Optional[str] = ..., otel_export: bool = ..., previous_otel_export: bool = ...) -> None: ...

class SetOrganizationNestedKvmRequest(_message.Message):
    __slots__ = ("organization_id", "nested_kvm")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    NESTED_KVM_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    nested_kvm: bool
    def __init__(self, organization_id: _Optional[str] = ..., nested_kvm: bool = ...) -> None: ...

class SetOrganizationNestedKvmResponse(_message.Message):
    __slots__ = ("organization_id", "nested_kvm", "previous_nested_kvm")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    NESTED_KVM_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_NESTED_KVM_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    nested_kvm: bool
    previous_nested_kvm: bool
    def __init__(self, organization_id: _Optional[str] = ..., nested_kvm: bool = ..., previous_nested_kvm: bool = ...) -> None: ...

class AdminNestedKvmAccessRequest(_message.Message):
    __slots__ = ("id", "organization_id", "organization_name", "organization_slug", "requester_user_id", "requester_email", "reason", "status", "reviewer_user_id", "review_note", "created_at", "reviewed_at", "updated_at", "organization_nested_kvm_enabled")
    ID_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_NAME_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_SLUG_FIELD_NUMBER: _ClassVar[int]
    REQUESTER_USER_ID_FIELD_NUMBER: _ClassVar[int]
    REQUESTER_EMAIL_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    REVIEWER_USER_ID_FIELD_NUMBER: _ClassVar[int]
    REVIEW_NOTE_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    REVIEWED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_NESTED_KVM_ENABLED_FIELD_NUMBER: _ClassVar[int]
    id: str
    organization_id: str
    organization_name: str
    organization_slug: str
    requester_user_id: str
    requester_email: str
    reason: str
    status: str
    reviewer_user_id: str
    review_note: str
    created_at: _timestamp_pb2.Timestamp
    reviewed_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    organization_nested_kvm_enabled: bool
    def __init__(self, id: _Optional[str] = ..., organization_id: _Optional[str] = ..., organization_name: _Optional[str] = ..., organization_slug: _Optional[str] = ..., requester_user_id: _Optional[str] = ..., requester_email: _Optional[str] = ..., reason: _Optional[str] = ..., status: _Optional[str] = ..., reviewer_user_id: _Optional[str] = ..., review_note: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., reviewed_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., organization_nested_kvm_enabled: bool = ...) -> None: ...

class ListNestedKvmAccessRequestsRequest(_message.Message):
    __slots__ = ("status", "organization_id", "limit")
    STATUS_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    status: str
    organization_id: str
    limit: int
    def __init__(self, status: _Optional[str] = ..., organization_id: _Optional[str] = ..., limit: _Optional[int] = ...) -> None: ...

class ListNestedKvmAccessRequestsResponse(_message.Message):
    __slots__ = ("requests",)
    REQUESTS_FIELD_NUMBER: _ClassVar[int]
    requests: _containers.RepeatedCompositeFieldContainer[AdminNestedKvmAccessRequest]
    def __init__(self, requests: _Optional[_Iterable[_Union[AdminNestedKvmAccessRequest, _Mapping]]] = ...) -> None: ...

class ApproveNestedKvmAccessRequestRequest(_message.Message):
    __slots__ = ("request_id", "review_note")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    REVIEW_NOTE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    review_note: str
    def __init__(self, request_id: _Optional[str] = ..., review_note: _Optional[str] = ...) -> None: ...

class ApproveNestedKvmAccessRequestResponse(_message.Message):
    __slots__ = ("request",)
    REQUEST_FIELD_NUMBER: _ClassVar[int]
    request: AdminNestedKvmAccessRequest
    def __init__(self, request: _Optional[_Union[AdminNestedKvmAccessRequest, _Mapping]] = ...) -> None: ...

class DenyNestedKvmAccessRequestRequest(_message.Message):
    __slots__ = ("request_id", "review_note")
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    REVIEW_NOTE_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    review_note: str
    def __init__(self, request_id: _Optional[str] = ..., review_note: _Optional[str] = ...) -> None: ...

class DenyNestedKvmAccessRequestResponse(_message.Message):
    __slots__ = ("request",)
    REQUEST_FIELD_NUMBER: _ClassVar[int]
    request: AdminNestedKvmAccessRequest
    def __init__(self, request: _Optional[_Union[AdminNestedKvmAccessRequest, _Mapping]] = ...) -> None: ...

class RevokeOrganizationNestedKvmAccessRequest(_message.Message):
    __slots__ = ("organization_id", "review_note")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    REVIEW_NOTE_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    review_note: str
    def __init__(self, organization_id: _Optional[str] = ..., review_note: _Optional[str] = ...) -> None: ...

class RevokeOrganizationNestedKvmAccessResponse(_message.Message):
    __slots__ = ("organization_id", "previous_nested_kvm")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_NESTED_KVM_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    previous_nested_kvm: bool
    def __init__(self, organization_id: _Optional[str] = ..., previous_nested_kvm: bool = ...) -> None: ...

class ListStandardRuntimeOrganizationsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class StandardRuntimeOrganization(_message.Message):
    __slots__ = ("organization_id", "slug", "name")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    SLUG_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    slug: str
    name: str
    def __init__(self, organization_id: _Optional[str] = ..., slug: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class ListStandardRuntimeOrganizationsResponse(_message.Message):
    __slots__ = ("organizations",)
    ORGANIZATIONS_FIELD_NUMBER: _ClassVar[int]
    organizations: _containers.RepeatedCompositeFieldContainer[StandardRuntimeOrganization]
    def __init__(self, organizations: _Optional[_Iterable[_Union[StandardRuntimeOrganization, _Mapping]]] = ...) -> None: ...

class SetOrganizationStandardRuntimeRequest(_message.Message):
    __slots__ = ("organization_id", "enabled")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    enabled: bool
    def __init__(self, organization_id: _Optional[str] = ..., enabled: bool = ...) -> None: ...

class SetOrganizationStandardRuntimeResponse(_message.Message):
    __slots__ = ("organization_id", "enabled", "previous_enabled")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_ENABLED_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    enabled: bool
    previous_enabled: bool
    def __init__(self, organization_id: _Optional[str] = ..., enabled: bool = ..., previous_enabled: bool = ...) -> None: ...

class AdjustOrganizationCreditRequest(_message.Message):
    __slots__ = ("organization_id", "amount_nano_eur", "reason", "idempotency_key", "confirmed_balance_nano_eur")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    IDEMPOTENCY_KEY_FIELD_NUMBER: _ClassVar[int]
    CONFIRMED_BALANCE_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    amount_nano_eur: int
    reason: str
    idempotency_key: str
    confirmed_balance_nano_eur: int
    def __init__(self, organization_id: _Optional[str] = ..., amount_nano_eur: _Optional[int] = ..., reason: _Optional[str] = ..., idempotency_key: _Optional[str] = ..., confirmed_balance_nano_eur: _Optional[int] = ...) -> None: ...

class AdjustOrganizationCreditResponse(_message.Message):
    __slots__ = ("organization_id", "balance_nano_eur", "applied")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    BALANCE_NANO_EUR_FIELD_NUMBER: _ClassVar[int]
    APPLIED_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    balance_nano_eur: int
    applied: bool
    def __init__(self, organization_id: _Optional[str] = ..., balance_nano_eur: _Optional[int] = ..., applied: bool = ...) -> None: ...

class SuspendAccountRequest(_message.Message):
    __slots__ = ("account_id", "reason")
    ACCOUNT_ID_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    account_id: str
    reason: str
    def __init__(self, account_id: _Optional[str] = ..., reason: _Optional[str] = ...) -> None: ...

class SuspendAccountResponse(_message.Message):
    __slots__ = ("account_id", "suspended_organization_ids", "shared_organization_ids", "ports_restricted", "created_environment_ids")
    ACCOUNT_ID_FIELD_NUMBER: _ClassVar[int]
    SUSPENDED_ORGANIZATION_IDS_FIELD_NUMBER: _ClassVar[int]
    SHARED_ORGANIZATION_IDS_FIELD_NUMBER: _ClassVar[int]
    PORTS_RESTRICTED_FIELD_NUMBER: _ClassVar[int]
    CREATED_ENVIRONMENT_IDS_FIELD_NUMBER: _ClassVar[int]
    account_id: str
    suspended_organization_ids: _containers.RepeatedScalarFieldContainer[str]
    shared_organization_ids: _containers.RepeatedScalarFieldContainer[str]
    ports_restricted: int
    created_environment_ids: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, account_id: _Optional[str] = ..., suspended_organization_ids: _Optional[_Iterable[str]] = ..., shared_organization_ids: _Optional[_Iterable[str]] = ..., ports_restricted: _Optional[int] = ..., created_environment_ids: _Optional[_Iterable[str]] = ...) -> None: ...

class UnsuspendAccountRequest(_message.Message):
    __slots__ = ("account_id",)
    ACCOUNT_ID_FIELD_NUMBER: _ClassVar[int]
    account_id: str
    def __init__(self, account_id: _Optional[str] = ...) -> None: ...

class UnsuspendAccountResponse(_message.Message):
    __slots__ = ("account_id", "unsuspended_organization_ids")
    ACCOUNT_ID_FIELD_NUMBER: _ClassVar[int]
    UNSUSPENDED_ORGANIZATION_IDS_FIELD_NUMBER: _ClassVar[int]
    account_id: str
    unsuspended_organization_ids: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, account_id: _Optional[str] = ..., unsuspended_organization_ids: _Optional[_Iterable[str]] = ...) -> None: ...

class AdminSuspendOrganizationRequest(_message.Message):
    __slots__ = ("organization_id", "reason")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    reason: str
    def __init__(self, organization_id: _Optional[str] = ..., reason: _Optional[str] = ...) -> None: ...

class AdminSuspendOrganizationResponse(_message.Message):
    __slots__ = ("organization_id", "stopped_environment_ids", "ports_restricted", "suspended_at")
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    STOPPED_ENVIRONMENT_IDS_FIELD_NUMBER: _ClassVar[int]
    PORTS_RESTRICTED_FIELD_NUMBER: _ClassVar[int]
    SUSPENDED_AT_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    stopped_environment_ids: _containers.RepeatedScalarFieldContainer[str]
    ports_restricted: int
    suspended_at: _timestamp_pb2.Timestamp
    def __init__(self, organization_id: _Optional[str] = ..., stopped_environment_ids: _Optional[_Iterable[str]] = ..., ports_restricted: _Optional[int] = ..., suspended_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class AdminUnsuspendOrganizationRequest(_message.Message):
    __slots__ = ("organization_id",)
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    def __init__(self, organization_id: _Optional[str] = ...) -> None: ...

class AdminUnsuspendOrganizationResponse(_message.Message):
    __slots__ = ("organization_id",)
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    organization_id: str
    def __init__(self, organization_id: _Optional[str] = ...) -> None: ...

class NodeMaintenanceSandbox(_message.Message):
    __slots__ = ("environment_id", "organization_id", "environment_name", "runtime_profile", "action", "phase", "error_message", "target_node")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_NAME_FIELD_NUMBER: _ClassVar[int]
    RUNTIME_PROFILE_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    PHASE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    TARGET_NODE_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    organization_id: str
    environment_name: str
    runtime_profile: str
    action: str
    phase: str
    error_message: str
    target_node: str
    def __init__(self, environment_id: _Optional[str] = ..., organization_id: _Optional[str] = ..., environment_name: _Optional[str] = ..., runtime_profile: _Optional[str] = ..., action: _Optional[str] = ..., phase: _Optional[str] = ..., error_message: _Optional[str] = ..., target_node: _Optional[str] = ...) -> None: ...

class NodeMaintenanceRun(_message.Message):
    __slots__ = ("run_id", "node_name", "state", "estimated_minutes", "created_at", "completed_at", "sandboxes", "remaining_node_pods", "remaining_warm_pool_pods")
    RUN_ID_FIELD_NUMBER: _ClassVar[int]
    NODE_NAME_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    ESTIMATED_MINUTES_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    COMPLETED_AT_FIELD_NUMBER: _ClassVar[int]
    SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    REMAINING_NODE_PODS_FIELD_NUMBER: _ClassVar[int]
    REMAINING_WARM_POOL_PODS_FIELD_NUMBER: _ClassVar[int]
    run_id: str
    node_name: str
    state: str
    estimated_minutes: int
    created_at: _timestamp_pb2.Timestamp
    completed_at: _timestamp_pb2.Timestamp
    sandboxes: _containers.RepeatedCompositeFieldContainer[NodeMaintenanceSandbox]
    remaining_node_pods: int
    remaining_warm_pool_pods: int
    def __init__(self, run_id: _Optional[str] = ..., node_name: _Optional[str] = ..., state: _Optional[str] = ..., estimated_minutes: _Optional[int] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., completed_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., sandboxes: _Optional[_Iterable[_Union[NodeMaintenanceSandbox, _Mapping]]] = ..., remaining_node_pods: _Optional[int] = ..., remaining_warm_pool_pods: _Optional[int] = ...) -> None: ...

class PrepareNodeMaintenanceRequest(_message.Message):
    __slots__ = ("node_name", "estimated_minutes")
    NODE_NAME_FIELD_NUMBER: _ClassVar[int]
    ESTIMATED_MINUTES_FIELD_NUMBER: _ClassVar[int]
    node_name: str
    estimated_minutes: int
    def __init__(self, node_name: _Optional[str] = ..., estimated_minutes: _Optional[int] = ...) -> None: ...

class PrepareNodeMaintenanceResponse(_message.Message):
    __slots__ = ("run",)
    RUN_FIELD_NUMBER: _ClassVar[int]
    run: NodeMaintenanceRun
    def __init__(self, run: _Optional[_Union[NodeMaintenanceRun, _Mapping]] = ...) -> None: ...

class GetNodeMaintenanceStatusRequest(_message.Message):
    __slots__ = ("run_id",)
    RUN_ID_FIELD_NUMBER: _ClassVar[int]
    run_id: str
    def __init__(self, run_id: _Optional[str] = ...) -> None: ...

class GetNodeMaintenanceStatusResponse(_message.Message):
    __slots__ = ("run",)
    RUN_FIELD_NUMBER: _ClassVar[int]
    run: NodeMaintenanceRun
    def __init__(self, run: _Optional[_Union[NodeMaintenanceRun, _Mapping]] = ...) -> None: ...

class CompleteNodeMaintenanceRequest(_message.Message):
    __slots__ = ("run_id",)
    RUN_ID_FIELD_NUMBER: _ClassVar[int]
    run_id: str
    def __init__(self, run_id: _Optional[str] = ...) -> None: ...

class CompleteNodeMaintenanceResponse(_message.Message):
    __slots__ = ("run",)
    RUN_FIELD_NUMBER: _ClassVar[int]
    run: NodeMaintenanceRun
    def __init__(self, run: _Optional[_Union[NodeMaintenanceRun, _Mapping]] = ...) -> None: ...

class GetRateLimitsRequest(_message.Message):
    __slots__ = ("user_query", "active_window_limit", "org_query")
    USER_QUERY_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_WINDOW_LIMIT_FIELD_NUMBER: _ClassVar[int]
    ORG_QUERY_FIELD_NUMBER: _ClassVar[int]
    user_query: str
    active_window_limit: int
    org_query: str
    def __init__(self, user_query: _Optional[str] = ..., active_window_limit: _Optional[int] = ..., org_query: _Optional[str] = ...) -> None: ...

class GlobalRateLimit(_message.Message):
    __slots__ = ("name", "key_prefix", "window_secs", "default_max", "paid_default_max", "per_user", "override_max", "updated_by", "updated_at", "per_org")
    NAME_FIELD_NUMBER: _ClassVar[int]
    KEY_PREFIX_FIELD_NUMBER: _ClassVar[int]
    WINDOW_SECS_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_MAX_FIELD_NUMBER: _ClassVar[int]
    PAID_DEFAULT_MAX_FIELD_NUMBER: _ClassVar[int]
    PER_USER_FIELD_NUMBER: _ClassVar[int]
    OVERRIDE_MAX_FIELD_NUMBER: _ClassVar[int]
    UPDATED_BY_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    PER_ORG_FIELD_NUMBER: _ClassVar[int]
    name: str
    key_prefix: str
    window_secs: int
    default_max: int
    paid_default_max: int
    per_user: bool
    override_max: int
    updated_by: str
    updated_at: _timestamp_pb2.Timestamp
    per_org: bool
    def __init__(self, name: _Optional[str] = ..., key_prefix: _Optional[str] = ..., window_secs: _Optional[int] = ..., default_max: _Optional[int] = ..., paid_default_max: _Optional[int] = ..., per_user: bool = ..., override_max: _Optional[int] = ..., updated_by: _Optional[str] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., per_org: bool = ...) -> None: ...

class UserRateLimitOverride(_message.Message):
    __slots__ = ("user_id", "user_email", "user_name", "name", "max_requests", "updated_by", "updated_at")
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    USER_EMAIL_FIELD_NUMBER: _ClassVar[int]
    USER_NAME_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    MAX_REQUESTS_FIELD_NUMBER: _ClassVar[int]
    UPDATED_BY_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    user_id: str
    user_email: str
    user_name: str
    name: str
    max_requests: int
    updated_by: str
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, user_id: _Optional[str] = ..., user_email: _Optional[str] = ..., user_name: _Optional[str] = ..., name: _Optional[str] = ..., max_requests: _Optional[int] = ..., updated_by: _Optional[str] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class OrgRateLimitOverride(_message.Message):
    __slots__ = ("org_id", "org_name", "org_slug", "name", "max_requests", "updated_by", "updated_at")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ORG_NAME_FIELD_NUMBER: _ClassVar[int]
    ORG_SLUG_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    MAX_REQUESTS_FIELD_NUMBER: _ClassVar[int]
    UPDATED_BY_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    org_name: str
    org_slug: str
    name: str
    max_requests: int
    updated_by: str
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, org_id: _Optional[str] = ..., org_name: _Optional[str] = ..., org_slug: _Optional[str] = ..., name: _Optional[str] = ..., max_requests: _Optional[int] = ..., updated_by: _Optional[str] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class RateLimitUserMatch(_message.Message):
    __slots__ = ("user_id", "email", "name")
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    user_id: str
    email: str
    name: str
    def __init__(self, user_id: _Optional[str] = ..., email: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class RateLimitOrgMatch(_message.Message):
    __slots__ = ("org_id", "name", "slug")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    SLUG_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    name: str
    slug: str
    def __init__(self, org_id: _Optional[str] = ..., name: _Optional[str] = ..., slug: _Optional[str] = ...) -> None: ...

class ActiveRateLimitWindow(_message.Message):
    __slots__ = ("key", "limit_name", "subject", "user_id", "user_email", "count", "effective_cap", "cap_source", "window_secs", "resets_at", "org_id", "org_name")
    KEY_FIELD_NUMBER: _ClassVar[int]
    LIMIT_NAME_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_FIELD_NUMBER: _ClassVar[int]
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    USER_EMAIL_FIELD_NUMBER: _ClassVar[int]
    COUNT_FIELD_NUMBER: _ClassVar[int]
    EFFECTIVE_CAP_FIELD_NUMBER: _ClassVar[int]
    CAP_SOURCE_FIELD_NUMBER: _ClassVar[int]
    WINDOW_SECS_FIELD_NUMBER: _ClassVar[int]
    RESETS_AT_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ORG_NAME_FIELD_NUMBER: _ClassVar[int]
    key: str
    limit_name: str
    subject: str
    user_id: str
    user_email: str
    count: int
    effective_cap: int
    cap_source: str
    window_secs: int
    resets_at: _timestamp_pb2.Timestamp
    org_id: str
    org_name: str
    def __init__(self, key: _Optional[str] = ..., limit_name: _Optional[str] = ..., subject: _Optional[str] = ..., user_id: _Optional[str] = ..., user_email: _Optional[str] = ..., count: _Optional[int] = ..., effective_cap: _Optional[int] = ..., cap_source: _Optional[str] = ..., window_secs: _Optional[int] = ..., resets_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., org_id: _Optional[str] = ..., org_name: _Optional[str] = ...) -> None: ...

class GetRateLimitsResponse(_message.Message):
    __slots__ = ("global_limits", "user_overrides", "active_windows", "matching_users", "org_overrides", "matching_orgs")
    GLOBAL_LIMITS_FIELD_NUMBER: _ClassVar[int]
    USER_OVERRIDES_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_WINDOWS_FIELD_NUMBER: _ClassVar[int]
    MATCHING_USERS_FIELD_NUMBER: _ClassVar[int]
    ORG_OVERRIDES_FIELD_NUMBER: _ClassVar[int]
    MATCHING_ORGS_FIELD_NUMBER: _ClassVar[int]
    global_limits: _containers.RepeatedCompositeFieldContainer[GlobalRateLimit]
    user_overrides: _containers.RepeatedCompositeFieldContainer[UserRateLimitOverride]
    active_windows: _containers.RepeatedCompositeFieldContainer[ActiveRateLimitWindow]
    matching_users: _containers.RepeatedCompositeFieldContainer[RateLimitUserMatch]
    org_overrides: _containers.RepeatedCompositeFieldContainer[OrgRateLimitOverride]
    matching_orgs: _containers.RepeatedCompositeFieldContainer[RateLimitOrgMatch]
    def __init__(self, global_limits: _Optional[_Iterable[_Union[GlobalRateLimit, _Mapping]]] = ..., user_overrides: _Optional[_Iterable[_Union[UserRateLimitOverride, _Mapping]]] = ..., active_windows: _Optional[_Iterable[_Union[ActiveRateLimitWindow, _Mapping]]] = ..., matching_users: _Optional[_Iterable[_Union[RateLimitUserMatch, _Mapping]]] = ..., org_overrides: _Optional[_Iterable[_Union[OrgRateLimitOverride, _Mapping]]] = ..., matching_orgs: _Optional[_Iterable[_Union[RateLimitOrgMatch, _Mapping]]] = ...) -> None: ...

class SetGlobalRateLimitRequest(_message.Message):
    __slots__ = ("name", "max_requests")
    NAME_FIELD_NUMBER: _ClassVar[int]
    MAX_REQUESTS_FIELD_NUMBER: _ClassVar[int]
    name: str
    max_requests: int
    def __init__(self, name: _Optional[str] = ..., max_requests: _Optional[int] = ...) -> None: ...

class SetGlobalRateLimitResponse(_message.Message):
    __slots__ = ("limit",)
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    limit: GlobalRateLimit
    def __init__(self, limit: _Optional[_Union[GlobalRateLimit, _Mapping]] = ...) -> None: ...

class ClearGlobalRateLimitRequest(_message.Message):
    __slots__ = ("name",)
    NAME_FIELD_NUMBER: _ClassVar[int]
    name: str
    def __init__(self, name: _Optional[str] = ...) -> None: ...

class ClearGlobalRateLimitResponse(_message.Message):
    __slots__ = ("name", "cleared")
    NAME_FIELD_NUMBER: _ClassVar[int]
    CLEARED_FIELD_NUMBER: _ClassVar[int]
    name: str
    cleared: bool
    def __init__(self, name: _Optional[str] = ..., cleared: bool = ...) -> None: ...

class SetUserRateLimitOverrideRequest(_message.Message):
    __slots__ = ("user_id", "name", "max_requests")
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    MAX_REQUESTS_FIELD_NUMBER: _ClassVar[int]
    user_id: str
    name: str
    max_requests: int
    def __init__(self, user_id: _Optional[str] = ..., name: _Optional[str] = ..., max_requests: _Optional[int] = ...) -> None: ...

class SetUserRateLimitOverrideResponse(_message.Message):
    __slots__ = ("user_override",)
    USER_OVERRIDE_FIELD_NUMBER: _ClassVar[int]
    user_override: UserRateLimitOverride
    def __init__(self, user_override: _Optional[_Union[UserRateLimitOverride, _Mapping]] = ...) -> None: ...

class ClearUserRateLimitOverrideRequest(_message.Message):
    __slots__ = ("user_id", "name")
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    user_id: str
    name: str
    def __init__(self, user_id: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class ClearUserRateLimitOverrideResponse(_message.Message):
    __slots__ = ("user_id", "name", "cleared")
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    CLEARED_FIELD_NUMBER: _ClassVar[int]
    user_id: str
    name: str
    cleared: bool
    def __init__(self, user_id: _Optional[str] = ..., name: _Optional[str] = ..., cleared: bool = ...) -> None: ...

class SetOrgRateLimitOverrideRequest(_message.Message):
    __slots__ = ("org_id", "name", "max_requests")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    MAX_REQUESTS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    name: str
    max_requests: int
    def __init__(self, org_id: _Optional[str] = ..., name: _Optional[str] = ..., max_requests: _Optional[int] = ...) -> None: ...

class SetOrgRateLimitOverrideResponse(_message.Message):
    __slots__ = ("org_override",)
    ORG_OVERRIDE_FIELD_NUMBER: _ClassVar[int]
    org_override: OrgRateLimitOverride
    def __init__(self, org_override: _Optional[_Union[OrgRateLimitOverride, _Mapping]] = ...) -> None: ...

class ClearOrgRateLimitOverrideRequest(_message.Message):
    __slots__ = ("org_id", "name")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    name: str
    def __init__(self, org_id: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class ClearOrgRateLimitOverrideResponse(_message.Message):
    __slots__ = ("org_id", "name", "cleared")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    CLEARED_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    name: str
    cleared: bool
    def __init__(self, org_id: _Optional[str] = ..., name: _Optional[str] = ..., cleared: bool = ...) -> None: ...

class MigrateEnvironmentRequest(_message.Message):
    __slots__ = ("environment_id", "target_node", "sync_timeout_seconds")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_NODE_FIELD_NUMBER: _ClassVar[int]
    SYNC_TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    target_node: str
    sync_timeout_seconds: int
    def __init__(self, environment_id: _Optional[str] = ..., target_node: _Optional[str] = ..., sync_timeout_seconds: _Optional[int] = ...) -> None: ...

class MigrateEnvironmentResponse(_message.Message):
    __slots__ = ("workflow_id", "environment_id", "target_node", "status")
    WORKFLOW_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_NODE_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    workflow_id: str
    environment_id: str
    target_node: str
    status: str
    def __init__(self, workflow_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., target_node: _Optional[str] = ..., status: _Optional[str] = ...) -> None: ...

class GetMetalVmTelemetryRequest(_message.Message):
    __slots__ = ("environment_id",)
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    def __init__(self, environment_id: _Optional[str] = ...) -> None: ...

class GetMetalVmTelemetryResponse(_message.Message):
    __slots__ = ("vm_id", "environment_id", "organization_id", "node_name", "phase", "confidential", "collected_at", "cpu_quota_us", "cpu_period_us", "baseline_cpu_quota_us", "memory_max_bytes", "cpu_usage_usec", "cpu_throttled_usec", "memory_current_bytes", "pids_current", "psi_cpu_some_avg10", "psi_memory_some_avg10", "psi_io_some_avg10", "net_rx_bytes", "net_tx_bytes", "block_read_bytes", "block_write_bytes", "tap_drops_total", "throttled", "throttled_cpu_percent", "quarantined", "anti_abuse_mode", "abuse_score", "throttle_threshold", "quarantine_threshold", "abuse_reasons", "recommended_action", "effective_action", "organization_abuse")
    VM_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_ID_FIELD_NUMBER: _ClassVar[int]
    NODE_NAME_FIELD_NUMBER: _ClassVar[int]
    PHASE_FIELD_NUMBER: _ClassVar[int]
    CONFIDENTIAL_FIELD_NUMBER: _ClassVar[int]
    COLLECTED_AT_FIELD_NUMBER: _ClassVar[int]
    CPU_QUOTA_US_FIELD_NUMBER: _ClassVar[int]
    CPU_PERIOD_US_FIELD_NUMBER: _ClassVar[int]
    BASELINE_CPU_QUOTA_US_FIELD_NUMBER: _ClassVar[int]
    MEMORY_MAX_BYTES_FIELD_NUMBER: _ClassVar[int]
    CPU_USAGE_USEC_FIELD_NUMBER: _ClassVar[int]
    CPU_THROTTLED_USEC_FIELD_NUMBER: _ClassVar[int]
    MEMORY_CURRENT_BYTES_FIELD_NUMBER: _ClassVar[int]
    PIDS_CURRENT_FIELD_NUMBER: _ClassVar[int]
    PSI_CPU_SOME_AVG10_FIELD_NUMBER: _ClassVar[int]
    PSI_MEMORY_SOME_AVG10_FIELD_NUMBER: _ClassVar[int]
    PSI_IO_SOME_AVG10_FIELD_NUMBER: _ClassVar[int]
    NET_RX_BYTES_FIELD_NUMBER: _ClassVar[int]
    NET_TX_BYTES_FIELD_NUMBER: _ClassVar[int]
    BLOCK_READ_BYTES_FIELD_NUMBER: _ClassVar[int]
    BLOCK_WRITE_BYTES_FIELD_NUMBER: _ClassVar[int]
    TAP_DROPS_TOTAL_FIELD_NUMBER: _ClassVar[int]
    THROTTLED_FIELD_NUMBER: _ClassVar[int]
    THROTTLED_CPU_PERCENT_FIELD_NUMBER: _ClassVar[int]
    QUARANTINED_FIELD_NUMBER: _ClassVar[int]
    ANTI_ABUSE_MODE_FIELD_NUMBER: _ClassVar[int]
    ABUSE_SCORE_FIELD_NUMBER: _ClassVar[int]
    THROTTLE_THRESHOLD_FIELD_NUMBER: _ClassVar[int]
    QUARANTINE_THRESHOLD_FIELD_NUMBER: _ClassVar[int]
    ABUSE_REASONS_FIELD_NUMBER: _ClassVar[int]
    RECOMMENDED_ACTION_FIELD_NUMBER: _ClassVar[int]
    EFFECTIVE_ACTION_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_ABUSE_FIELD_NUMBER: _ClassVar[int]
    vm_id: str
    environment_id: str
    organization_id: str
    node_name: str
    phase: str
    confidential: bool
    collected_at: _timestamp_pb2.Timestamp
    cpu_quota_us: int
    cpu_period_us: int
    baseline_cpu_quota_us: int
    memory_max_bytes: int
    cpu_usage_usec: int
    cpu_throttled_usec: int
    memory_current_bytes: int
    pids_current: int
    psi_cpu_some_avg10: float
    psi_memory_some_avg10: float
    psi_io_some_avg10: float
    net_rx_bytes: int
    net_tx_bytes: int
    block_read_bytes: int
    block_write_bytes: int
    tap_drops_total: int
    throttled: bool
    throttled_cpu_percent: int
    quarantined: bool
    anti_abuse_mode: str
    abuse_score: int
    throttle_threshold: int
    quarantine_threshold: int
    abuse_reasons: _containers.RepeatedScalarFieldContainer[str]
    recommended_action: str
    effective_action: str
    organization_abuse: OrganizationAbuseSignals
    def __init__(self, vm_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., organization_id: _Optional[str] = ..., node_name: _Optional[str] = ..., phase: _Optional[str] = ..., confidential: bool = ..., collected_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., cpu_quota_us: _Optional[int] = ..., cpu_period_us: _Optional[int] = ..., baseline_cpu_quota_us: _Optional[int] = ..., memory_max_bytes: _Optional[int] = ..., cpu_usage_usec: _Optional[int] = ..., cpu_throttled_usec: _Optional[int] = ..., memory_current_bytes: _Optional[int] = ..., pids_current: _Optional[int] = ..., psi_cpu_some_avg10: _Optional[float] = ..., psi_memory_some_avg10: _Optional[float] = ..., psi_io_some_avg10: _Optional[float] = ..., net_rx_bytes: _Optional[int] = ..., net_tx_bytes: _Optional[int] = ..., block_read_bytes: _Optional[int] = ..., block_write_bytes: _Optional[int] = ..., tap_drops_total: _Optional[int] = ..., throttled: bool = ..., throttled_cpu_percent: _Optional[int] = ..., quarantined: bool = ..., anti_abuse_mode: _Optional[str] = ..., abuse_score: _Optional[int] = ..., throttle_threshold: _Optional[int] = ..., quarantine_threshold: _Optional[int] = ..., abuse_reasons: _Optional[_Iterable[str]] = ..., recommended_action: _Optional[str] = ..., effective_action: _Optional[str] = ..., organization_abuse: _Optional[_Union[OrganizationAbuseSignals, _Mapping]] = ...) -> None: ...

class ThrottleMetalVmRequest(_message.Message):
    __slots__ = ("environment_id", "cpu_quota_percent", "reason")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    CPU_QUOTA_PERCENT_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    cpu_quota_percent: int
    reason: str
    def __init__(self, environment_id: _Optional[str] = ..., cpu_quota_percent: _Optional[int] = ..., reason: _Optional[str] = ...) -> None: ...

class ThrottleMetalVmResponse(_message.Message):
    __slots__ = ("vm_id", "environment_id", "cpu_quota_us", "cpu_period_us", "baseline_cpu_quota_us", "cpu_quota_percent", "throttled", "reason")
    VM_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    CPU_QUOTA_US_FIELD_NUMBER: _ClassVar[int]
    CPU_PERIOD_US_FIELD_NUMBER: _ClassVar[int]
    BASELINE_CPU_QUOTA_US_FIELD_NUMBER: _ClassVar[int]
    CPU_QUOTA_PERCENT_FIELD_NUMBER: _ClassVar[int]
    THROTTLED_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    vm_id: str
    environment_id: str
    cpu_quota_us: int
    cpu_period_us: int
    baseline_cpu_quota_us: int
    cpu_quota_percent: int
    throttled: bool
    reason: str
    def __init__(self, vm_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., cpu_quota_us: _Optional[int] = ..., cpu_period_us: _Optional[int] = ..., baseline_cpu_quota_us: _Optional[int] = ..., cpu_quota_percent: _Optional[int] = ..., throttled: bool = ..., reason: _Optional[str] = ...) -> None: ...

class QuarantineMetalVmRequest(_message.Message):
    __slots__ = ("environment_id", "pause_vm", "lock_tap", "capture_forensic_snapshot", "snapshot_id", "reason")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PAUSE_VM_FIELD_NUMBER: _ClassVar[int]
    LOCK_TAP_FIELD_NUMBER: _ClassVar[int]
    CAPTURE_FORENSIC_SNAPSHOT_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    pause_vm: bool
    lock_tap: bool
    capture_forensic_snapshot: bool
    snapshot_id: str
    reason: str
    def __init__(self, environment_id: _Optional[str] = ..., pause_vm: bool = ..., lock_tap: bool = ..., capture_forensic_snapshot: bool = ..., snapshot_id: _Optional[str] = ..., reason: _Optional[str] = ...) -> None: ...

class QuarantineMetalVmResponse(_message.Message):
    __slots__ = ("vm_id", "environment_id", "phase", "paused", "tap_locked", "forensic_snapshot_id", "quarantined", "reason")
    VM_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PHASE_FIELD_NUMBER: _ClassVar[int]
    PAUSED_FIELD_NUMBER: _ClassVar[int]
    TAP_LOCKED_FIELD_NUMBER: _ClassVar[int]
    FORENSIC_SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    QUARANTINED_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    vm_id: str
    environment_id: str
    phase: str
    paused: bool
    tap_locked: bool
    forensic_snapshot_id: str
    quarantined: bool
    reason: str
    def __init__(self, vm_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., phase: _Optional[str] = ..., paused: bool = ..., tap_locked: bool = ..., forensic_snapshot_id: _Optional[str] = ..., quarantined: bool = ..., reason: _Optional[str] = ...) -> None: ...

class UnquarantineMetalVmRequest(_message.Message):
    __slots__ = ("environment_id", "resume_vm", "unlock_tap", "reason")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    RESUME_VM_FIELD_NUMBER: _ClassVar[int]
    UNLOCK_TAP_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    resume_vm: bool
    unlock_tap: bool
    reason: str
    def __init__(self, environment_id: _Optional[str] = ..., resume_vm: bool = ..., unlock_tap: bool = ..., reason: _Optional[str] = ...) -> None: ...

class UnquarantineMetalVmResponse(_message.Message):
    __slots__ = ("vm_id", "environment_id", "phase", "paused", "tap_locked", "quarantined", "reason")
    VM_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PHASE_FIELD_NUMBER: _ClassVar[int]
    PAUSED_FIELD_NUMBER: _ClassVar[int]
    TAP_LOCKED_FIELD_NUMBER: _ClassVar[int]
    QUARANTINED_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    vm_id: str
    environment_id: str
    phase: str
    paused: bool
    tap_locked: bool
    quarantined: bool
    reason: str
    def __init__(self, vm_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., phase: _Optional[str] = ..., paused: bool = ..., tap_locked: bool = ..., quarantined: bool = ..., reason: _Optional[str] = ...) -> None: ...
