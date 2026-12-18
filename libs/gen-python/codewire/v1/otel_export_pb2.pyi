from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class OrgOtelSignal(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ORG_OTEL_SIGNAL_UNSPECIFIED: _ClassVar[OrgOtelSignal]
    ORG_OTEL_SIGNAL_METRICS: _ClassVar[OrgOtelSignal]
    ORG_OTEL_SIGNAL_TRACES: _ClassVar[OrgOtelSignal]
    ORG_OTEL_SIGNAL_LOGS: _ClassVar[OrgOtelSignal]

class OrgOtelDeliveryState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ORG_OTEL_DELIVERY_STATE_UNSPECIFIED: _ClassVar[OrgOtelDeliveryState]
    ORG_OTEL_DELIVERY_STATE_NOT_CONFIGURED: _ClassVar[OrgOtelDeliveryState]
    ORG_OTEL_DELIVERY_STATE_DISABLED: _ClassVar[OrgOtelDeliveryState]
    ORG_OTEL_DELIVERY_STATE_PAUSED_PLAN_INELIGIBLE: _ClassVar[OrgOtelDeliveryState]
    ORG_OTEL_DELIVERY_STATE_HEALTHY: _ClassVar[OrgOtelDeliveryState]
    ORG_OTEL_DELIVERY_STATE_DEGRADED: _ClassVar[OrgOtelDeliveryState]
    ORG_OTEL_DELIVERY_STATE_CIRCUIT_OPEN: _ClassVar[OrgOtelDeliveryState]
ORG_OTEL_SIGNAL_UNSPECIFIED: OrgOtelSignal
ORG_OTEL_SIGNAL_METRICS: OrgOtelSignal
ORG_OTEL_SIGNAL_TRACES: OrgOtelSignal
ORG_OTEL_SIGNAL_LOGS: OrgOtelSignal
ORG_OTEL_DELIVERY_STATE_UNSPECIFIED: OrgOtelDeliveryState
ORG_OTEL_DELIVERY_STATE_NOT_CONFIGURED: OrgOtelDeliveryState
ORG_OTEL_DELIVERY_STATE_DISABLED: OrgOtelDeliveryState
ORG_OTEL_DELIVERY_STATE_PAUSED_PLAN_INELIGIBLE: OrgOtelDeliveryState
ORG_OTEL_DELIVERY_STATE_HEALTHY: OrgOtelDeliveryState
ORG_OTEL_DELIVERY_STATE_DEGRADED: OrgOtelDeliveryState
ORG_OTEL_DELIVERY_STATE_CIRCUIT_OPEN: OrgOtelDeliveryState

class OrgOtelHeaderMetadata(_message.Message):
    __slots__ = ("name", "is_set", "updated_at")
    NAME_FIELD_NUMBER: _ClassVar[int]
    IS_SET_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    name: str
    is_set: bool
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, name: _Optional[str] = ..., is_set: bool = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class OrgOtelHeaderMutation(_message.Message):
    __slots__ = ("name", "keep_existing", "set_value", "remove")
    NAME_FIELD_NUMBER: _ClassVar[int]
    KEEP_EXISTING_FIELD_NUMBER: _ClassVar[int]
    SET_VALUE_FIELD_NUMBER: _ClassVar[int]
    REMOVE_FIELD_NUMBER: _ClassVar[int]
    name: str
    keep_existing: bool
    set_value: str
    remove: bool
    def __init__(self, name: _Optional[str] = ..., keep_existing: bool = ..., set_value: _Optional[str] = ..., remove: bool = ...) -> None: ...

class OrgOtelDeliveryStatus(_message.Message):
    __slots__ = ("state", "last_delivery_at", "last_success_at", "last_error_at", "last_http_status", "last_error_code", "last_error_summary", "consecutive_failures", "circuit_open_until")
    STATE_FIELD_NUMBER: _ClassVar[int]
    LAST_DELIVERY_AT_FIELD_NUMBER: _ClassVar[int]
    LAST_SUCCESS_AT_FIELD_NUMBER: _ClassVar[int]
    LAST_ERROR_AT_FIELD_NUMBER: _ClassVar[int]
    LAST_HTTP_STATUS_FIELD_NUMBER: _ClassVar[int]
    LAST_ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    LAST_ERROR_SUMMARY_FIELD_NUMBER: _ClassVar[int]
    CONSECUTIVE_FAILURES_FIELD_NUMBER: _ClassVar[int]
    CIRCUIT_OPEN_UNTIL_FIELD_NUMBER: _ClassVar[int]
    state: OrgOtelDeliveryState
    last_delivery_at: _timestamp_pb2.Timestamp
    last_success_at: _timestamp_pb2.Timestamp
    last_error_at: _timestamp_pb2.Timestamp
    last_http_status: int
    last_error_code: str
    last_error_summary: str
    consecutive_failures: int
    circuit_open_until: _timestamp_pb2.Timestamp
    def __init__(self, state: _Optional[_Union[OrgOtelDeliveryState, str]] = ..., last_delivery_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., last_success_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., last_error_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., last_http_status: _Optional[int] = ..., last_error_code: _Optional[str] = ..., last_error_summary: _Optional[str] = ..., consecutive_failures: _Optional[int] = ..., circuit_open_until: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class OrgOtelConfig(_message.Message):
    __slots__ = ("org_id", "enabled", "endpoint_url", "metrics_enabled", "traces_enabled", "logs_enabled", "headers", "updated_by_user_id", "created_at", "updated_at")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    ENDPOINT_URL_FIELD_NUMBER: _ClassVar[int]
    METRICS_ENABLED_FIELD_NUMBER: _ClassVar[int]
    TRACES_ENABLED_FIELD_NUMBER: _ClassVar[int]
    LOGS_ENABLED_FIELD_NUMBER: _ClassVar[int]
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    UPDATED_BY_USER_ID_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    enabled: bool
    endpoint_url: str
    metrics_enabled: bool
    traces_enabled: bool
    logs_enabled: bool
    headers: _containers.RepeatedCompositeFieldContainer[OrgOtelHeaderMetadata]
    updated_by_user_id: str
    created_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, org_id: _Optional[str] = ..., enabled: bool = ..., endpoint_url: _Optional[str] = ..., metrics_enabled: bool = ..., traces_enabled: bool = ..., logs_enabled: bool = ..., headers: _Optional[_Iterable[_Union[OrgOtelHeaderMetadata, _Mapping]]] = ..., updated_by_user_id: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetOrgOtelConfigRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class GetOrgOtelConfigResponse(_message.Message):
    __slots__ = ("plan_eligible", "current_plan_key", "config", "delivery_status")
    PLAN_ELIGIBLE_FIELD_NUMBER: _ClassVar[int]
    CURRENT_PLAN_KEY_FIELD_NUMBER: _ClassVar[int]
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    DELIVERY_STATUS_FIELD_NUMBER: _ClassVar[int]
    plan_eligible: bool
    current_plan_key: str
    config: OrgOtelConfig
    delivery_status: OrgOtelDeliveryStatus
    def __init__(self, plan_eligible: bool = ..., current_plan_key: _Optional[str] = ..., config: _Optional[_Union[OrgOtelConfig, _Mapping]] = ..., delivery_status: _Optional[_Union[OrgOtelDeliveryStatus, _Mapping]] = ...) -> None: ...

class UpdateOrgOtelConfigRequest(_message.Message):
    __slots__ = ("org_id", "enabled", "endpoint_url", "metrics_enabled", "traces_enabled", "logs_enabled", "headers")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    ENDPOINT_URL_FIELD_NUMBER: _ClassVar[int]
    METRICS_ENABLED_FIELD_NUMBER: _ClassVar[int]
    TRACES_ENABLED_FIELD_NUMBER: _ClassVar[int]
    LOGS_ENABLED_FIELD_NUMBER: _ClassVar[int]
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    enabled: bool
    endpoint_url: str
    metrics_enabled: bool
    traces_enabled: bool
    logs_enabled: bool
    headers: _containers.RepeatedCompositeFieldContainer[OrgOtelHeaderMutation]
    def __init__(self, org_id: _Optional[str] = ..., enabled: bool = ..., endpoint_url: _Optional[str] = ..., metrics_enabled: bool = ..., traces_enabled: bool = ..., logs_enabled: bool = ..., headers: _Optional[_Iterable[_Union[OrgOtelHeaderMutation, _Mapping]]] = ...) -> None: ...

class UpdateOrgOtelConfigResponse(_message.Message):
    __slots__ = ("config", "delivery_status")
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    DELIVERY_STATUS_FIELD_NUMBER: _ClassVar[int]
    config: OrgOtelConfig
    delivery_status: OrgOtelDeliveryStatus
    def __init__(self, config: _Optional[_Union[OrgOtelConfig, _Mapping]] = ..., delivery_status: _Optional[_Union[OrgOtelDeliveryStatus, _Mapping]] = ...) -> None: ...

class DeleteOrgOtelConfigRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class DeleteOrgOtelConfigResponse(_message.Message):
    __slots__ = ("deleted",)
    DELETED_FIELD_NUMBER: _ClassVar[int]
    deleted: bool
    def __init__(self, deleted: bool = ...) -> None: ...

class TestOrgOtelConnectionRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class OrgOtelSignalTestResult(_message.Message):
    __slots__ = ("signal", "ok", "http_status", "latency_ms", "error_code", "error_summary")
    SIGNAL_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    HTTP_STATUS_FIELD_NUMBER: _ClassVar[int]
    LATENCY_MS_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_SUMMARY_FIELD_NUMBER: _ClassVar[int]
    signal: OrgOtelSignal
    ok: bool
    http_status: int
    latency_ms: int
    error_code: str
    error_summary: str
    def __init__(self, signal: _Optional[_Union[OrgOtelSignal, str]] = ..., ok: bool = ..., http_status: _Optional[int] = ..., latency_ms: _Optional[int] = ..., error_code: _Optional[str] = ..., error_summary: _Optional[str] = ...) -> None: ...

class TestOrgOtelConnectionResponse(_message.Message):
    __slots__ = ("ok", "results", "delivery_status")
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULTS_FIELD_NUMBER: _ClassVar[int]
    DELIVERY_STATUS_FIELD_NUMBER: _ClassVar[int]
    ok: bool
    results: _containers.RepeatedCompositeFieldContainer[OrgOtelSignalTestResult]
    delivery_status: OrgOtelDeliveryStatus
    def __init__(self, ok: bool = ..., results: _Optional[_Iterable[_Union[OrgOtelSignalTestResult, _Mapping]]] = ..., delivery_status: _Optional[_Union[OrgOtelDeliveryStatus, _Mapping]] = ...) -> None: ...
