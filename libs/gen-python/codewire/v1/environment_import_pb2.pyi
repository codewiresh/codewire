from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class EnvironmentImportState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ENVIRONMENT_IMPORT_STATE_UNSPECIFIED: _ClassVar[EnvironmentImportState]
    ENVIRONMENT_IMPORT_STATE_PROVISIONING: _ClassVar[EnvironmentImportState]
    ENVIRONMENT_IMPORT_STATE_UPLOADING: _ClassVar[EnvironmentImportState]
    ENVIRONMENT_IMPORT_STATE_HYDRATING: _ClassVar[EnvironmentImportState]
    ENVIRONMENT_IMPORT_STATE_COMPLETED: _ClassVar[EnvironmentImportState]
    ENVIRONMENT_IMPORT_STATE_FAILED: _ClassVar[EnvironmentImportState]
    ENVIRONMENT_IMPORT_STATE_ABORTED: _ClassVar[EnvironmentImportState]
ENVIRONMENT_IMPORT_STATE_UNSPECIFIED: EnvironmentImportState
ENVIRONMENT_IMPORT_STATE_PROVISIONING: EnvironmentImportState
ENVIRONMENT_IMPORT_STATE_UPLOADING: EnvironmentImportState
ENVIRONMENT_IMPORT_STATE_HYDRATING: EnvironmentImportState
ENVIRONMENT_IMPORT_STATE_COMPLETED: EnvironmentImportState
ENVIRONMENT_IMPORT_STATE_FAILED: EnvironmentImportState
ENVIRONMENT_IMPORT_STATE_ABORTED: EnvironmentImportState

class EnvironmentImportSpec(_message.Message):
    __slots__ = ("archive_sha256", "compressed_bytes", "uncompressed_bytes", "entry_count", "include_home", "source_arch")
    ARCHIVE_SHA256_FIELD_NUMBER: _ClassVar[int]
    COMPRESSED_BYTES_FIELD_NUMBER: _ClassVar[int]
    UNCOMPRESSED_BYTES_FIELD_NUMBER: _ClassVar[int]
    ENTRY_COUNT_FIELD_NUMBER: _ClassVar[int]
    INCLUDE_HOME_FIELD_NUMBER: _ClassVar[int]
    SOURCE_ARCH_FIELD_NUMBER: _ClassVar[int]
    archive_sha256: str
    compressed_bytes: int
    uncompressed_bytes: int
    entry_count: int
    include_home: bool
    source_arch: str
    def __init__(self, archive_sha256: _Optional[str] = ..., compressed_bytes: _Optional[int] = ..., uncompressed_bytes: _Optional[int] = ..., entry_count: _Optional[int] = ..., include_home: bool = ..., source_arch: _Optional[str] = ...) -> None: ...

class EnvironmentImportStatus(_message.Message):
    __slots__ = ("environment_id", "org_id", "state", "archive_sha256", "compressed_bytes", "uncompressed_bytes", "received_bytes", "entry_count", "include_home", "source_arch", "failure_code", "created_at", "updated_at", "expires_at")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    ARCHIVE_SHA256_FIELD_NUMBER: _ClassVar[int]
    COMPRESSED_BYTES_FIELD_NUMBER: _ClassVar[int]
    UNCOMPRESSED_BYTES_FIELD_NUMBER: _ClassVar[int]
    RECEIVED_BYTES_FIELD_NUMBER: _ClassVar[int]
    ENTRY_COUNT_FIELD_NUMBER: _ClassVar[int]
    INCLUDE_HOME_FIELD_NUMBER: _ClassVar[int]
    SOURCE_ARCH_FIELD_NUMBER: _ClassVar[int]
    FAILURE_CODE_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    org_id: str
    state: EnvironmentImportState
    archive_sha256: str
    compressed_bytes: int
    uncompressed_bytes: int
    received_bytes: int
    entry_count: int
    include_home: bool
    source_arch: str
    failure_code: str
    created_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    expires_at: _timestamp_pb2.Timestamp
    def __init__(self, environment_id: _Optional[str] = ..., org_id: _Optional[str] = ..., state: _Optional[_Union[EnvironmentImportState, str]] = ..., archive_sha256: _Optional[str] = ..., compressed_bytes: _Optional[int] = ..., uncompressed_bytes: _Optional[int] = ..., received_bytes: _Optional[int] = ..., entry_count: _Optional[int] = ..., include_home: bool = ..., source_arch: _Optional[str] = ..., failure_code: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., expires_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetImportStatusRequest(_message.Message):
    __slots__ = ("org_id", "environment_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ...) -> None: ...

class GetImportStatusResponse(_message.Message):
    __slots__ = ("status",)
    STATUS_FIELD_NUMBER: _ClassVar[int]
    status: EnvironmentImportStatus
    def __init__(self, status: _Optional[_Union[EnvironmentImportStatus, _Mapping]] = ...) -> None: ...

class UploadImportPartRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "offset", "part_sha256", "data")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    OFFSET_FIELD_NUMBER: _ClassVar[int]
    PART_SHA256_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    offset: int
    part_sha256: str
    data: bytes
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., offset: _Optional[int] = ..., part_sha256: _Optional[str] = ..., data: _Optional[bytes] = ...) -> None: ...

class UploadImportPartResponse(_message.Message):
    __slots__ = ("status",)
    STATUS_FIELD_NUMBER: _ClassVar[int]
    status: EnvironmentImportStatus
    def __init__(self, status: _Optional[_Union[EnvironmentImportStatus, _Mapping]] = ...) -> None: ...

class CompleteImportRequest(_message.Message):
    __slots__ = ("org_id", "environment_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ...) -> None: ...

class CompleteImportResponse(_message.Message):
    __slots__ = ("status",)
    STATUS_FIELD_NUMBER: _ClassVar[int]
    status: EnvironmentImportStatus
    def __init__(self, status: _Optional[_Union[EnvironmentImportStatus, _Mapping]] = ...) -> None: ...

class AbortImportRequest(_message.Message):
    __slots__ = ("org_id", "environment_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ...) -> None: ...

class AbortImportResponse(_message.Message):
    __slots__ = ("status",)
    STATUS_FIELD_NUMBER: _ClassVar[int]
    status: EnvironmentImportStatus
    def __init__(self, status: _Optional[_Union[EnvironmentImportStatus, _Mapping]] = ...) -> None: ...
