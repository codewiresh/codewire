from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CacheOrgConfig(_message.Message):
    __slots__ = ("org_id", "enabled", "quota_bytes", "protected_reserve_pct", "default_ttl_days", "policy_version", "updated_at")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    QUOTA_BYTES_FIELD_NUMBER: _ClassVar[int]
    PROTECTED_RESERVE_PCT_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_TTL_DAYS_FIELD_NUMBER: _ClassVar[int]
    POLICY_VERSION_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    enabled: bool
    quota_bytes: int
    protected_reserve_pct: int
    default_ttl_days: int
    policy_version: int
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, org_id: _Optional[str] = ..., enabled: bool = ..., quota_bytes: _Optional[int] = ..., protected_reserve_pct: _Optional[int] = ..., default_ttl_days: _Optional[int] = ..., policy_version: _Optional[int] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class CacheUsageSummary(_message.Message):
    __slots__ = ("active_bytes", "included_bytes", "overage_bytes", "overage_rate_nano_eur_per_gib_hour", "plan_key", "rate_card", "has_usage_sample", "last_sampled_at")
    ACTIVE_BYTES_FIELD_NUMBER: _ClassVar[int]
    INCLUDED_BYTES_FIELD_NUMBER: _ClassVar[int]
    OVERAGE_BYTES_FIELD_NUMBER: _ClassVar[int]
    OVERAGE_RATE_NANO_EUR_PER_GIB_HOUR_FIELD_NUMBER: _ClassVar[int]
    PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    RATE_CARD_FIELD_NUMBER: _ClassVar[int]
    HAS_USAGE_SAMPLE_FIELD_NUMBER: _ClassVar[int]
    LAST_SAMPLED_AT_FIELD_NUMBER: _ClassVar[int]
    active_bytes: int
    included_bytes: int
    overage_bytes: int
    overage_rate_nano_eur_per_gib_hour: int
    plan_key: str
    rate_card: str
    has_usage_sample: bool
    last_sampled_at: _timestamp_pb2.Timestamp
    def __init__(self, active_bytes: _Optional[int] = ..., included_bytes: _Optional[int] = ..., overage_bytes: _Optional[int] = ..., overage_rate_nano_eur_per_gib_hour: _Optional[int] = ..., plan_key: _Optional[str] = ..., rate_card: _Optional[str] = ..., has_usage_sample: bool = ..., last_sampled_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class CacheOidcRule(_message.Message):
    __slots__ = ("id", "org_id", "priority", "name", "issuer", "match_claims", "read_scopes", "write_scope_template", "allowed_protocols", "max_ttl_secs", "created_by", "created_at")
    class MatchClaimsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PRIORITY_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    ISSUER_FIELD_NUMBER: _ClassVar[int]
    MATCH_CLAIMS_FIELD_NUMBER: _ClassVar[int]
    READ_SCOPES_FIELD_NUMBER: _ClassVar[int]
    WRITE_SCOPE_TEMPLATE_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_PROTOCOLS_FIELD_NUMBER: _ClassVar[int]
    MAX_TTL_SECS_FIELD_NUMBER: _ClassVar[int]
    CREATED_BY_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    id: str
    org_id: str
    priority: int
    name: str
    issuer: str
    match_claims: _containers.ScalarMap[str, str]
    read_scopes: _containers.RepeatedScalarFieldContainer[str]
    write_scope_template: str
    allowed_protocols: _containers.RepeatedScalarFieldContainer[str]
    max_ttl_secs: int
    created_by: str
    created_at: _timestamp_pb2.Timestamp
    def __init__(self, id: _Optional[str] = ..., org_id: _Optional[str] = ..., priority: _Optional[int] = ..., name: _Optional[str] = ..., issuer: _Optional[str] = ..., match_claims: _Optional[_Mapping[str, str]] = ..., read_scopes: _Optional[_Iterable[str]] = ..., write_scope_template: _Optional[str] = ..., allowed_protocols: _Optional[_Iterable[str]] = ..., max_ttl_secs: _Optional[int] = ..., created_by: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetCacheConfigRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class GetCacheConfigResponse(_message.Message):
    __slots__ = ("config", "usage")
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    USAGE_FIELD_NUMBER: _ClassVar[int]
    config: CacheOrgConfig
    usage: CacheUsageSummary
    def __init__(self, config: _Optional[_Union[CacheOrgConfig, _Mapping]] = ..., usage: _Optional[_Union[CacheUsageSummary, _Mapping]] = ...) -> None: ...

class UpdateCacheConfigRequest(_message.Message):
    __slots__ = ("org_id", "enabled", "quota_bytes", "protected_reserve_pct", "default_ttl_days")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    QUOTA_BYTES_FIELD_NUMBER: _ClassVar[int]
    PROTECTED_RESERVE_PCT_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_TTL_DAYS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    enabled: bool
    quota_bytes: int
    protected_reserve_pct: int
    default_ttl_days: int
    def __init__(self, org_id: _Optional[str] = ..., enabled: bool = ..., quota_bytes: _Optional[int] = ..., protected_reserve_pct: _Optional[int] = ..., default_ttl_days: _Optional[int] = ...) -> None: ...

class UpdateCacheConfigResponse(_message.Message):
    __slots__ = ("config",)
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    config: CacheOrgConfig
    def __init__(self, config: _Optional[_Union[CacheOrgConfig, _Mapping]] = ...) -> None: ...

class CreateCacheOidcRuleRequest(_message.Message):
    __slots__ = ("org_id", "priority", "name", "issuer", "match_claims", "read_scopes", "write_scope_template", "allowed_protocols", "max_ttl_secs")
    class MatchClaimsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PRIORITY_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    ISSUER_FIELD_NUMBER: _ClassVar[int]
    MATCH_CLAIMS_FIELD_NUMBER: _ClassVar[int]
    READ_SCOPES_FIELD_NUMBER: _ClassVar[int]
    WRITE_SCOPE_TEMPLATE_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_PROTOCOLS_FIELD_NUMBER: _ClassVar[int]
    MAX_TTL_SECS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    priority: int
    name: str
    issuer: str
    match_claims: _containers.ScalarMap[str, str]
    read_scopes: _containers.RepeatedScalarFieldContainer[str]
    write_scope_template: str
    allowed_protocols: _containers.RepeatedScalarFieldContainer[str]
    max_ttl_secs: int
    def __init__(self, org_id: _Optional[str] = ..., priority: _Optional[int] = ..., name: _Optional[str] = ..., issuer: _Optional[str] = ..., match_claims: _Optional[_Mapping[str, str]] = ..., read_scopes: _Optional[_Iterable[str]] = ..., write_scope_template: _Optional[str] = ..., allowed_protocols: _Optional[_Iterable[str]] = ..., max_ttl_secs: _Optional[int] = ...) -> None: ...

class CreateCacheOidcRuleResponse(_message.Message):
    __slots__ = ("rule",)
    RULE_FIELD_NUMBER: _ClassVar[int]
    rule: CacheOidcRule
    def __init__(self, rule: _Optional[_Union[CacheOidcRule, _Mapping]] = ...) -> None: ...

class ListCacheOidcRulesRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ListCacheOidcRulesResponse(_message.Message):
    __slots__ = ("rules",)
    RULES_FIELD_NUMBER: _ClassVar[int]
    rules: _containers.RepeatedCompositeFieldContainer[CacheOidcRule]
    def __init__(self, rules: _Optional[_Iterable[_Union[CacheOidcRule, _Mapping]]] = ...) -> None: ...

class DeleteCacheOidcRuleRequest(_message.Message):
    __slots__ = ("org_id", "rule_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    RULE_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    rule_id: str
    def __init__(self, org_id: _Optional[str] = ..., rule_id: _Optional[str] = ...) -> None: ...

class DeleteCacheOidcRuleResponse(_message.Message):
    __slots__ = ("deleted",)
    DELETED_FIELD_NUMBER: _ClassVar[int]
    deleted: bool
    def __init__(self, deleted: bool = ...) -> None: ...

class PurgeCacheScopeRequest(_message.Message):
    __slots__ = ("org_id", "scope", "prefix")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SCOPE_FIELD_NUMBER: _ClassVar[int]
    PREFIX_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    scope: str
    prefix: str
    def __init__(self, org_id: _Optional[str] = ..., scope: _Optional[str] = ..., prefix: _Optional[str] = ...) -> None: ...

class PurgeCacheScopeResponse(_message.Message):
    __slots__ = ("deleted_objects", "policy_version")
    DELETED_OBJECTS_FIELD_NUMBER: _ClassVar[int]
    POLICY_VERSION_FIELD_NUMBER: _ClassVar[int]
    deleted_objects: int
    policy_version: int
    def __init__(self, deleted_objects: _Optional[int] = ..., policy_version: _Optional[int] = ...) -> None: ...
