from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class OperationState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    OPERATION_STATE_UNSPECIFIED: _ClassVar[OperationState]
    OPERATION_STATE_PENDING: _ClassVar[OperationState]
    OPERATION_STATE_RUNNING: _ClassVar[OperationState]
    OPERATION_STATE_COMPLETED: _ClassVar[OperationState]
    OPERATION_STATE_FAILED: _ClassVar[OperationState]
    OPERATION_STATE_CANCELLED: _ClassVar[OperationState]

class OperationDiskState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    OPERATION_DISK_STATE_UNSPECIFIED: _ClassVar[OperationDiskState]
    OPERATION_DISK_STATE_INTACT: _ClassVar[OperationDiskState]
    OPERATION_DISK_STATE_UNCHANGED: _ClassVar[OperationDiskState]
    OPERATION_DISK_STATE_PARTIALLY_WRITTEN: _ClassVar[OperationDiskState]
    OPERATION_DISK_STATE_UNKNOWN: _ClassVar[OperationDiskState]
OPERATION_STATE_UNSPECIFIED: OperationState
OPERATION_STATE_PENDING: OperationState
OPERATION_STATE_RUNNING: OperationState
OPERATION_STATE_COMPLETED: OperationState
OPERATION_STATE_FAILED: OperationState
OPERATION_STATE_CANCELLED: OperationState
OPERATION_DISK_STATE_UNSPECIFIED: OperationDiskState
OPERATION_DISK_STATE_INTACT: OperationDiskState
OPERATION_DISK_STATE_UNCHANGED: OperationDiskState
OPERATION_DISK_STATE_PARTIALLY_WRITTEN: OperationDiskState
OPERATION_DISK_STATE_UNKNOWN: OperationDiskState

class Operation(_message.Message):
    __slots__ = ("id", "kind", "subject_id", "environment_id", "environment_name", "state", "last_completed_step", "current_step", "last_progress_at", "disk_state", "safe_next_actions", "failure_code", "last_error", "attempts", "max_attempts", "created_at", "updated_at", "completed_at")
    ID_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_NAME_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    LAST_COMPLETED_STEP_FIELD_NUMBER: _ClassVar[int]
    CURRENT_STEP_FIELD_NUMBER: _ClassVar[int]
    LAST_PROGRESS_AT_FIELD_NUMBER: _ClassVar[int]
    DISK_STATE_FIELD_NUMBER: _ClassVar[int]
    SAFE_NEXT_ACTIONS_FIELD_NUMBER: _ClassVar[int]
    FAILURE_CODE_FIELD_NUMBER: _ClassVar[int]
    LAST_ERROR_FIELD_NUMBER: _ClassVar[int]
    ATTEMPTS_FIELD_NUMBER: _ClassVar[int]
    MAX_ATTEMPTS_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    COMPLETED_AT_FIELD_NUMBER: _ClassVar[int]
    id: str
    kind: str
    subject_id: str
    environment_id: str
    environment_name: str
    state: OperationState
    last_completed_step: str
    current_step: str
    last_progress_at: _timestamp_pb2.Timestamp
    disk_state: OperationDiskState
    safe_next_actions: _containers.RepeatedScalarFieldContainer[str]
    failure_code: str
    last_error: str
    attempts: int
    max_attempts: int
    created_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    completed_at: _timestamp_pb2.Timestamp
    def __init__(self, id: _Optional[str] = ..., kind: _Optional[str] = ..., subject_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., environment_name: _Optional[str] = ..., state: _Optional[_Union[OperationState, str]] = ..., last_completed_step: _Optional[str] = ..., current_step: _Optional[str] = ..., last_progress_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., disk_state: _Optional[_Union[OperationDiskState, str]] = ..., safe_next_actions: _Optional[_Iterable[str]] = ..., failure_code: _Optional[str] = ..., last_error: _Optional[str] = ..., attempts: _Optional[int] = ..., max_attempts: _Optional[int] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., completed_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetOperationRequest(_message.Message):
    __slots__ = ("org_id", "operation_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    operation_id: str
    def __init__(self, org_id: _Optional[str] = ..., operation_id: _Optional[str] = ...) -> None: ...

class GetOperationResponse(_message.Message):
    __slots__ = ("operation",)
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    operation: Operation
    def __init__(self, operation: _Optional[_Union[Operation, _Mapping]] = ...) -> None: ...

class ListOperationsRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "limit")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    limit: int
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., limit: _Optional[int] = ...) -> None: ...

class ListOperationsResponse(_message.Message):
    __slots__ = ("operations",)
    OPERATIONS_FIELD_NUMBER: _ClassVar[int]
    operations: _containers.RepeatedCompositeFieldContainer[Operation]
    def __init__(self, operations: _Optional[_Iterable[_Union[Operation, _Mapping]]] = ...) -> None: ...

class ResumeOperationRequest(_message.Message):
    __slots__ = ("org_id", "operation_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    operation_id: str
    def __init__(self, org_id: _Optional[str] = ..., operation_id: _Optional[str] = ...) -> None: ...

class ResumeOperationResponse(_message.Message):
    __slots__ = ("operation", "already_active")
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    ALREADY_ACTIVE_FIELD_NUMBER: _ClassVar[int]
    operation: Operation
    already_active: bool
    def __init__(self, operation: _Optional[_Union[Operation, _Mapping]] = ..., already_active: bool = ...) -> None: ...

class CancelOperationRequest(_message.Message):
    __slots__ = ("org_id", "operation_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    operation_id: str
    def __init__(self, org_id: _Optional[str] = ..., operation_id: _Optional[str] = ...) -> None: ...

class CancelOperationResponse(_message.Message):
    __slots__ = ("operation", "already_cancelled")
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    ALREADY_CANCELLED_FIELD_NUMBER: _ClassVar[int]
    operation: Operation
    already_cancelled: bool
    def __init__(self, operation: _Optional[_Union[Operation, _Mapping]] = ..., already_cancelled: bool = ...) -> None: ...
