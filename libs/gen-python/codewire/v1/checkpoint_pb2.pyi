import datetime

from codewire.v1 import snapshot_pb2 as _snapshot_pb2
from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CheckpointState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CHECKPOINT_STATE_UNSPECIFIED: _ClassVar[CheckpointState]
    CHECKPOINT_STATE_CAPTURING: _ClassVar[CheckpointState]
    CHECKPOINT_STATE_READY: _ClassVar[CheckpointState]
    CHECKPOINT_STATE_FAILED: _ClassVar[CheckpointState]
    CHECKPOINT_STATE_DELETING: _ClassVar[CheckpointState]

class CheckpointRestoreState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CHECKPOINT_RESTORE_STATE_UNSPECIFIED: _ClassVar[CheckpointRestoreState]
    CHECKPOINT_RESTORE_STATE_PENDING: _ClassVar[CheckpointRestoreState]
    CHECKPOINT_RESTORE_STATE_STOPPING: _ClassVar[CheckpointRestoreState]
    CHECKPOINT_RESTORE_STATE_STAGING: _ClassVar[CheckpointRestoreState]
    CHECKPOINT_RESTORE_STATE_RESTORING: _ClassVar[CheckpointRestoreState]
    CHECKPOINT_RESTORE_STATE_SUCCEEDED: _ClassVar[CheckpointRestoreState]
    CHECKPOINT_RESTORE_STATE_FAILED: _ClassVar[CheckpointRestoreState]
CHECKPOINT_STATE_UNSPECIFIED: CheckpointState
CHECKPOINT_STATE_CAPTURING: CheckpointState
CHECKPOINT_STATE_READY: CheckpointState
CHECKPOINT_STATE_FAILED: CheckpointState
CHECKPOINT_STATE_DELETING: CheckpointState
CHECKPOINT_RESTORE_STATE_UNSPECIFIED: CheckpointRestoreState
CHECKPOINT_RESTORE_STATE_PENDING: CheckpointRestoreState
CHECKPOINT_RESTORE_STATE_STOPPING: CheckpointRestoreState
CHECKPOINT_RESTORE_STATE_STAGING: CheckpointRestoreState
CHECKPOINT_RESTORE_STATE_RESTORING: CheckpointRestoreState
CHECKPOINT_RESTORE_STATE_SUCCEEDED: CheckpointRestoreState
CHECKPOINT_RESTORE_STATE_FAILED: CheckpointRestoreState

class Checkpoint(_message.Message):
    __slots__ = ("id", "org_id", "environment_id", "name", "state", "failure_code", "size_bytes", "live_checkpoint", "created_at", "updated_at")
    ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    FAILURE_CODE_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    LIVE_CHECKPOINT_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    id: str
    org_id: str
    environment_id: str
    name: str
    state: CheckpointState
    failure_code: str
    size_bytes: int
    live_checkpoint: _snapshot_pb2.SnapshotLiveCheckpoint
    created_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, id: _Optional[str] = ..., org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., name: _Optional[str] = ..., state: _Optional[_Union[CheckpointState, str]] = ..., failure_code: _Optional[str] = ..., size_bytes: _Optional[int] = ..., live_checkpoint: _Optional[_Union[_snapshot_pb2.SnapshotLiveCheckpoint, _Mapping]] = ..., created_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class CreateCheckpointRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "name")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    name: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class CreateCheckpointResponse(_message.Message):
    __slots__ = ("checkpoint",)
    CHECKPOINT_FIELD_NUMBER: _ClassVar[int]
    checkpoint: Checkpoint
    def __init__(self, checkpoint: _Optional[_Union[Checkpoint, _Mapping]] = ...) -> None: ...

class ListCheckpointsRequest(_message.Message):
    __slots__ = ("org_id", "environment_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ...) -> None: ...

class ListCheckpointsResponse(_message.Message):
    __slots__ = ("checkpoints",)
    CHECKPOINTS_FIELD_NUMBER: _ClassVar[int]
    checkpoints: _containers.RepeatedCompositeFieldContainer[Checkpoint]
    def __init__(self, checkpoints: _Optional[_Iterable[_Union[Checkpoint, _Mapping]]] = ...) -> None: ...

class GetCheckpointRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "checkpoint_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    checkpoint_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., checkpoint_id: _Optional[str] = ...) -> None: ...

class GetCheckpointResponse(_message.Message):
    __slots__ = ("checkpoint",)
    CHECKPOINT_FIELD_NUMBER: _ClassVar[int]
    checkpoint: Checkpoint
    def __init__(self, checkpoint: _Optional[_Union[Checkpoint, _Mapping]] = ...) -> None: ...

class DeleteCheckpointRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "checkpoint_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    checkpoint_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., checkpoint_id: _Optional[str] = ...) -> None: ...

class DeleteCheckpointResponse(_message.Message):
    __slots__ = ("checkpoint",)
    CHECKPOINT_FIELD_NUMBER: _ClassVar[int]
    checkpoint: Checkpoint
    def __init__(self, checkpoint: _Optional[_Union[Checkpoint, _Mapping]] = ...) -> None: ...

class CheckpointRestoreOperation(_message.Message):
    __slots__ = ("id", "org_id", "environment_id", "checkpoint_id", "state", "previous_state", "allow_cold_fallback", "restored_live", "fallback_reason", "error_code", "error_message", "created_at", "updated_at", "completed_at")
    ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_STATE_FIELD_NUMBER: _ClassVar[int]
    ALLOW_COLD_FALLBACK_FIELD_NUMBER: _ClassVar[int]
    RESTORED_LIVE_FIELD_NUMBER: _ClassVar[int]
    FALLBACK_REASON_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    COMPLETED_AT_FIELD_NUMBER: _ClassVar[int]
    id: str
    org_id: str
    environment_id: str
    checkpoint_id: str
    state: CheckpointRestoreState
    previous_state: str
    allow_cold_fallback: bool
    restored_live: bool
    fallback_reason: str
    error_code: str
    error_message: str
    created_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    completed_at: _timestamp_pb2.Timestamp
    def __init__(self, id: _Optional[str] = ..., org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., checkpoint_id: _Optional[str] = ..., state: _Optional[_Union[CheckpointRestoreState, str]] = ..., previous_state: _Optional[str] = ..., allow_cold_fallback: _Optional[bool] = ..., restored_live: _Optional[bool] = ..., fallback_reason: _Optional[str] = ..., error_code: _Optional[str] = ..., error_message: _Optional[str] = ..., created_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., completed_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class RestoreCheckpointRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "checkpoint_id", "confirm_discard_state", "allow_cold_fallback")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    CONFIRM_DISCARD_STATE_FIELD_NUMBER: _ClassVar[int]
    ALLOW_COLD_FALLBACK_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    checkpoint_id: str
    confirm_discard_state: bool
    allow_cold_fallback: bool
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., checkpoint_id: _Optional[str] = ..., confirm_discard_state: _Optional[bool] = ..., allow_cold_fallback: _Optional[bool] = ...) -> None: ...

class RestoreCheckpointResponse(_message.Message):
    __slots__ = ("operation",)
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    operation: CheckpointRestoreOperation
    def __init__(self, operation: _Optional[_Union[CheckpointRestoreOperation, _Mapping]] = ...) -> None: ...

class GetCheckpointRestoreOperationRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "operation_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    operation_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., operation_id: _Optional[str] = ...) -> None: ...

class GetCheckpointRestoreOperationResponse(_message.Message):
    __slots__ = ("operation",)
    OPERATION_FIELD_NUMBER: _ClassVar[int]
    operation: CheckpointRestoreOperation
    def __init__(self, operation: _Optional[_Union[CheckpointRestoreOperation, _Mapping]] = ...) -> None: ...
