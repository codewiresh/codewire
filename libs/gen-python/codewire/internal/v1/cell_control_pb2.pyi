from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CellEnvironmentState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CELL_ENVIRONMENT_STATE_UNSPECIFIED: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_PENDING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_PENDING_BUILD: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_BUILDING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_BUILD_FAILED: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_PULLING_SNAPSHOT: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_CREATING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_STARTING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_RUNNING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_STOPPING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_STOPPED: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_ARCHIVING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_ARCHIVED: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_RESTORING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_RESIZING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_DESTROYING: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_DESTROYED: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_ERROR: _ClassVar[CellEnvironmentState]
    CELL_ENVIRONMENT_STATE_UNKNOWN: _ClassVar[CellEnvironmentState]

class CellEnvironmentExistence(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CELL_ENVIRONMENT_EXISTENCE_UNSPECIFIED: _ClassVar[CellEnvironmentExistence]
    CELL_ENVIRONMENT_EXISTENCE_ACTIVE: _ClassVar[CellEnvironmentExistence]
    CELL_ENVIRONMENT_EXISTENCE_TERMINAL_DESTROYED: _ClassVar[CellEnvironmentExistence]
    CELL_ENVIRONMENT_EXISTENCE_TERMINAL_FAILED: _ClassVar[CellEnvironmentExistence]
    CELL_ENVIRONMENT_EXISTENCE_NOT_FOUND: _ClassVar[CellEnvironmentExistence]

class CellArtifactState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CELL_ARTIFACT_STATE_UNSPECIFIED: _ClassVar[CellArtifactState]
    CELL_ARTIFACT_STATE_CAPTURING: _ClassVar[CellArtifactState]
    CELL_ARTIFACT_STATE_READY: _ClassVar[CellArtifactState]
    CELL_ARTIFACT_STATE_FAILED: _ClassVar[CellArtifactState]
    CELL_ARTIFACT_STATE_DELETING: _ClassVar[CellArtifactState]
CELL_ENVIRONMENT_STATE_UNSPECIFIED: CellEnvironmentState
CELL_ENVIRONMENT_STATE_PENDING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_PENDING_BUILD: CellEnvironmentState
CELL_ENVIRONMENT_STATE_BUILDING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_BUILD_FAILED: CellEnvironmentState
CELL_ENVIRONMENT_STATE_PULLING_SNAPSHOT: CellEnvironmentState
CELL_ENVIRONMENT_STATE_CREATING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_STARTING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_RUNNING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_STOPPING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_STOPPED: CellEnvironmentState
CELL_ENVIRONMENT_STATE_ARCHIVING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_ARCHIVED: CellEnvironmentState
CELL_ENVIRONMENT_STATE_RESTORING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_RESIZING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_DESTROYING: CellEnvironmentState
CELL_ENVIRONMENT_STATE_DESTROYED: CellEnvironmentState
CELL_ENVIRONMENT_STATE_ERROR: CellEnvironmentState
CELL_ENVIRONMENT_STATE_UNKNOWN: CellEnvironmentState
CELL_ENVIRONMENT_EXISTENCE_UNSPECIFIED: CellEnvironmentExistence
CELL_ENVIRONMENT_EXISTENCE_ACTIVE: CellEnvironmentExistence
CELL_ENVIRONMENT_EXISTENCE_TERMINAL_DESTROYED: CellEnvironmentExistence
CELL_ENVIRONMENT_EXISTENCE_TERMINAL_FAILED: CellEnvironmentExistence
CELL_ENVIRONMENT_EXISTENCE_NOT_FOUND: CellEnvironmentExistence
CELL_ARTIFACT_STATE_UNSPECIFIED: CellArtifactState
CELL_ARTIFACT_STATE_CAPTURING: CellArtifactState
CELL_ARTIFACT_STATE_READY: CellArtifactState
CELL_ARTIFACT_STATE_FAILED: CellArtifactState
CELL_ARTIFACT_STATE_DELETING: CellArtifactState

class ReportEnvironmentStateRequest(_message.Message):
    __slots__ = ("environment_id", "operation_generation", "state", "error_reason", "recoverable", "observed_at")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    ERROR_REASON_FIELD_NUMBER: _ClassVar[int]
    RECOVERABLE_FIELD_NUMBER: _ClassVar[int]
    OBSERVED_AT_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    operation_generation: int
    state: CellEnvironmentState
    error_reason: str
    recoverable: bool
    observed_at: _timestamp_pb2.Timestamp
    def __init__(self, environment_id: _Optional[str] = ..., operation_generation: _Optional[int] = ..., state: _Optional[_Union[CellEnvironmentState, str]] = ..., error_reason: _Optional[str] = ..., recoverable: bool = ..., observed_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ReportEnvironmentStateResponse(_message.Message):
    __slots__ = ("current_state", "operation_generation", "applied")
    CURRENT_STATE_FIELD_NUMBER: _ClassVar[int]
    OPERATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    APPLIED_FIELD_NUMBER: _ClassVar[int]
    current_state: CellEnvironmentState
    operation_generation: int
    applied: bool
    def __init__(self, current_state: _Optional[_Union[CellEnvironmentState, str]] = ..., operation_generation: _Optional[int] = ..., applied: bool = ...) -> None: ...

class LookupEnvironmentExistenceRequest(_message.Message):
    __slots__ = ("environment_ids",)
    ENVIRONMENT_IDS_FIELD_NUMBER: _ClassVar[int]
    environment_ids: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, environment_ids: _Optional[_Iterable[str]] = ...) -> None: ...

class CellEnvironmentExistenceResult(_message.Message):
    __slots__ = ("environment_id", "existence", "state", "operation_generation")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    EXISTENCE_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    OPERATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    existence: CellEnvironmentExistence
    state: CellEnvironmentState
    operation_generation: int
    def __init__(self, environment_id: _Optional[str] = ..., existence: _Optional[_Union[CellEnvironmentExistence, str]] = ..., state: _Optional[_Union[CellEnvironmentState, str]] = ..., operation_generation: _Optional[int] = ...) -> None: ...

class LookupEnvironmentExistenceResponse(_message.Message):
    __slots__ = ("results",)
    RESULTS_FIELD_NUMBER: _ClassVar[int]
    results: _containers.RepeatedCompositeFieldContainer[CellEnvironmentExistenceResult]
    def __init__(self, results: _Optional[_Iterable[_Union[CellEnvironmentExistenceResult, _Mapping]]] = ...) -> None: ...

class ReportSnapshotMetadataRequest(_message.Message):
    __slots__ = ("snapshot_id", "state", "size_bytes", "failure_code", "observed_at")
    SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    FAILURE_CODE_FIELD_NUMBER: _ClassVar[int]
    OBSERVED_AT_FIELD_NUMBER: _ClassVar[int]
    snapshot_id: str
    state: CellArtifactState
    size_bytes: int
    failure_code: str
    observed_at: _timestamp_pb2.Timestamp
    def __init__(self, snapshot_id: _Optional[str] = ..., state: _Optional[_Union[CellArtifactState, str]] = ..., size_bytes: _Optional[int] = ..., failure_code: _Optional[str] = ..., observed_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ReportSnapshotMetadataResponse(_message.Message):
    __slots__ = ("applied",)
    APPLIED_FIELD_NUMBER: _ClassVar[int]
    applied: bool
    def __init__(self, applied: bool = ...) -> None: ...

class ReportCheckpointMetadataRequest(_message.Message):
    __slots__ = ("checkpoint_id", "state", "size_bytes", "failure_code", "live_checkpoint_record_json", "observed_at")
    CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    FAILURE_CODE_FIELD_NUMBER: _ClassVar[int]
    LIVE_CHECKPOINT_RECORD_JSON_FIELD_NUMBER: _ClassVar[int]
    OBSERVED_AT_FIELD_NUMBER: _ClassVar[int]
    checkpoint_id: str
    state: CellArtifactState
    size_bytes: int
    failure_code: str
    live_checkpoint_record_json: str
    observed_at: _timestamp_pb2.Timestamp
    def __init__(self, checkpoint_id: _Optional[str] = ..., state: _Optional[_Union[CellArtifactState, str]] = ..., size_bytes: _Optional[int] = ..., failure_code: _Optional[str] = ..., live_checkpoint_record_json: _Optional[str] = ..., observed_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ReportCheckpointMetadataResponse(_message.Message):
    __slots__ = ("applied",)
    APPLIED_FIELD_NUMBER: _ClassVar[int]
    applied: bool
    def __init__(self, applied: bool = ...) -> None: ...

class CellUsageSample(_message.Message):
    __slots__ = ("environment_id", "running_seconds_delta", "observed_at", "idempotency_key")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    RUNNING_SECONDS_DELTA_FIELD_NUMBER: _ClassVar[int]
    OBSERVED_AT_FIELD_NUMBER: _ClassVar[int]
    IDEMPOTENCY_KEY_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    running_seconds_delta: int
    observed_at: _timestamp_pb2.Timestamp
    idempotency_key: str
    def __init__(self, environment_id: _Optional[str] = ..., running_seconds_delta: _Optional[int] = ..., observed_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., idempotency_key: _Optional[str] = ...) -> None: ...

class ReportUsageLedgerRequest(_message.Message):
    __slots__ = ("samples",)
    SAMPLES_FIELD_NUMBER: _ClassVar[int]
    samples: _containers.RepeatedCompositeFieldContainer[CellUsageSample]
    def __init__(self, samples: _Optional[_Iterable[_Union[CellUsageSample, _Mapping]]] = ...) -> None: ...

class ReportUsageLedgerResponse(_message.Message):
    __slots__ = ("accepted_count",)
    ACCEPTED_COUNT_FIELD_NUMBER: _ClassVar[int]
    accepted_count: int
    def __init__(self, accepted_count: _Optional[int] = ...) -> None: ...

class DispatchEnvironmentCommandRequest(_message.Message):
    __slots__ = ("environment_id", "action")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    action: str
    def __init__(self, environment_id: _Optional[str] = ..., action: _Optional[str] = ...) -> None: ...

class DispatchEnvironmentCommandResponse(_message.Message):
    __slots__ = ("accepted", "cell_id")
    ACCEPTED_FIELD_NUMBER: _ClassVar[int]
    CELL_ID_FIELD_NUMBER: _ClassVar[int]
    accepted: bool
    cell_id: str
    def __init__(self, accepted: bool = ..., cell_id: _Optional[str] = ...) -> None: ...
