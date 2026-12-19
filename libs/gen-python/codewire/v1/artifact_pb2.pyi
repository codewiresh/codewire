from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class ArtifactVisibility(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ARTIFACT_VISIBILITY_UNSPECIFIED: _ClassVar[ArtifactVisibility]
    ARTIFACT_VISIBILITY_PRIVATE: _ClassVar[ArtifactVisibility]
    ARTIFACT_VISIBILITY_ORG_MEMBERS: _ClassVar[ArtifactVisibility]

class ArtifactRenderKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ARTIFACT_RENDER_KIND_UNSPECIFIED: _ClassVar[ArtifactRenderKind]
    ARTIFACT_RENDER_KIND_MARKDOWN: _ClassVar[ArtifactRenderKind]
    ARTIFACT_RENDER_KIND_IMAGE: _ClassVar[ArtifactRenderKind]
    ARTIFACT_RENDER_KIND_DOWNLOAD: _ClassVar[ArtifactRenderKind]
ARTIFACT_VISIBILITY_UNSPECIFIED: ArtifactVisibility
ARTIFACT_VISIBILITY_PRIVATE: ArtifactVisibility
ARTIFACT_VISIBILITY_ORG_MEMBERS: ArtifactVisibility
ARTIFACT_RENDER_KIND_UNSPECIFIED: ArtifactRenderKind
ARTIFACT_RENDER_KIND_MARKDOWN: ArtifactRenderKind
ARTIFACT_RENDER_KIND_IMAGE: ArtifactRenderKind
ARTIFACT_RENDER_KIND_DOWNLOAD: ArtifactRenderKind

class ArtifactSummary(_message.Message):
    __slots__ = ("id", "org_id", "creator_user_id", "creator_display_name", "title", "visibility", "latest_version", "latest_filename", "latest_content_type", "latest_render_kind", "latest_size_bytes", "latest_publisher_label", "source_environment_id", "source_environment_name", "created_at", "updated_at")
    ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    CREATOR_USER_ID_FIELD_NUMBER: _ClassVar[int]
    CREATOR_DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    TITLE_FIELD_NUMBER: _ClassVar[int]
    VISIBILITY_FIELD_NUMBER: _ClassVar[int]
    LATEST_VERSION_FIELD_NUMBER: _ClassVar[int]
    LATEST_FILENAME_FIELD_NUMBER: _ClassVar[int]
    LATEST_CONTENT_TYPE_FIELD_NUMBER: _ClassVar[int]
    LATEST_RENDER_KIND_FIELD_NUMBER: _ClassVar[int]
    LATEST_SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    LATEST_PUBLISHER_LABEL_FIELD_NUMBER: _ClassVar[int]
    SOURCE_ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_ENVIRONMENT_NAME_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    id: str
    org_id: str
    creator_user_id: str
    creator_display_name: str
    title: str
    visibility: ArtifactVisibility
    latest_version: int
    latest_filename: str
    latest_content_type: str
    latest_render_kind: ArtifactRenderKind
    latest_size_bytes: int
    latest_publisher_label: str
    source_environment_id: str
    source_environment_name: str
    created_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, id: _Optional[str] = ..., org_id: _Optional[str] = ..., creator_user_id: _Optional[str] = ..., creator_display_name: _Optional[str] = ..., title: _Optional[str] = ..., visibility: _Optional[_Union[ArtifactVisibility, str]] = ..., latest_version: _Optional[int] = ..., latest_filename: _Optional[str] = ..., latest_content_type: _Optional[str] = ..., latest_render_kind: _Optional[_Union[ArtifactRenderKind, str]] = ..., latest_size_bytes: _Optional[int] = ..., latest_publisher_label: _Optional[str] = ..., source_environment_id: _Optional[str] = ..., source_environment_name: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ArtifactVersionInfo(_message.Message):
    __slots__ = ("id", "artifact_id", "version_number", "filename", "content_type", "render_kind", "size_bytes", "sha256", "source_environment_id", "source_environment_name", "source_session_id", "publisher_label", "created_by_user_id", "created_by_display_name", "created_at", "committed_at", "viewer_path")
    ID_FIELD_NUMBER: _ClassVar[int]
    ARTIFACT_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_NUMBER_FIELD_NUMBER: _ClassVar[int]
    FILENAME_FIELD_NUMBER: _ClassVar[int]
    CONTENT_TYPE_FIELD_NUMBER: _ClassVar[int]
    RENDER_KIND_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    SHA256_FIELD_NUMBER: _ClassVar[int]
    SOURCE_ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_ENVIRONMENT_NAME_FIELD_NUMBER: _ClassVar[int]
    SOURCE_SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    PUBLISHER_LABEL_FIELD_NUMBER: _ClassVar[int]
    CREATED_BY_USER_ID_FIELD_NUMBER: _ClassVar[int]
    CREATED_BY_DISPLAY_NAME_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    COMMITTED_AT_FIELD_NUMBER: _ClassVar[int]
    VIEWER_PATH_FIELD_NUMBER: _ClassVar[int]
    id: str
    artifact_id: str
    version_number: int
    filename: str
    content_type: str
    render_kind: ArtifactRenderKind
    size_bytes: int
    sha256: str
    source_environment_id: str
    source_environment_name: str
    source_session_id: str
    publisher_label: str
    created_by_user_id: str
    created_by_display_name: str
    created_at: _timestamp_pb2.Timestamp
    committed_at: _timestamp_pb2.Timestamp
    viewer_path: str
    def __init__(self, id: _Optional[str] = ..., artifact_id: _Optional[str] = ..., version_number: _Optional[int] = ..., filename: _Optional[str] = ..., content_type: _Optional[str] = ..., render_kind: _Optional[_Union[ArtifactRenderKind, str]] = ..., size_bytes: _Optional[int] = ..., sha256: _Optional[str] = ..., source_environment_id: _Optional[str] = ..., source_environment_name: _Optional[str] = ..., source_session_id: _Optional[str] = ..., publisher_label: _Optional[str] = ..., created_by_user_id: _Optional[str] = ..., created_by_display_name: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., committed_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., viewer_path: _Optional[str] = ...) -> None: ...

class BeginArtifactUploadRequest(_message.Message):
    __slots__ = ("org_id", "artifact_id", "filename", "title", "expected_size_bytes", "content_type_hint", "publisher_label", "session_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ARTIFACT_ID_FIELD_NUMBER: _ClassVar[int]
    FILENAME_FIELD_NUMBER: _ClassVar[int]
    TITLE_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    CONTENT_TYPE_HINT_FIELD_NUMBER: _ClassVar[int]
    PUBLISHER_LABEL_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    artifact_id: str
    filename: str
    title: str
    expected_size_bytes: int
    content_type_hint: str
    publisher_label: str
    session_id: str
    def __init__(self, org_id: _Optional[str] = ..., artifact_id: _Optional[str] = ..., filename: _Optional[str] = ..., title: _Optional[str] = ..., expected_size_bytes: _Optional[int] = ..., content_type_hint: _Optional[str] = ..., publisher_label: _Optional[str] = ..., session_id: _Optional[str] = ...) -> None: ...

class BeginArtifactUploadResponse(_message.Message):
    __slots__ = ("upload_id", "artifact_id", "version_number", "max_chunk_bytes")
    UPLOAD_ID_FIELD_NUMBER: _ClassVar[int]
    ARTIFACT_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_NUMBER_FIELD_NUMBER: _ClassVar[int]
    MAX_CHUNK_BYTES_FIELD_NUMBER: _ClassVar[int]
    upload_id: str
    artifact_id: str
    version_number: int
    max_chunk_bytes: int
    def __init__(self, upload_id: _Optional[str] = ..., artifact_id: _Optional[str] = ..., version_number: _Optional[int] = ..., max_chunk_bytes: _Optional[int] = ...) -> None: ...

class UploadArtifactChunkRequest(_message.Message):
    __slots__ = ("upload_id", "offset", "data")
    UPLOAD_ID_FIELD_NUMBER: _ClassVar[int]
    OFFSET_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    upload_id: str
    offset: int
    data: bytes
    def __init__(self, upload_id: _Optional[str] = ..., offset: _Optional[int] = ..., data: _Optional[bytes] = ...) -> None: ...

class UploadArtifactChunkResponse(_message.Message):
    __slots__ = ("upload_id", "bytes_received")
    UPLOAD_ID_FIELD_NUMBER: _ClassVar[int]
    BYTES_RECEIVED_FIELD_NUMBER: _ClassVar[int]
    upload_id: str
    bytes_received: int
    def __init__(self, upload_id: _Optional[str] = ..., bytes_received: _Optional[int] = ...) -> None: ...

class CompleteArtifactUploadRequest(_message.Message):
    __slots__ = ("upload_id", "expected_sha256")
    UPLOAD_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_SHA256_FIELD_NUMBER: _ClassVar[int]
    upload_id: str
    expected_sha256: str
    def __init__(self, upload_id: _Optional[str] = ..., expected_sha256: _Optional[str] = ...) -> None: ...

class CompleteArtifactUploadResponse(_message.Message):
    __slots__ = ("artifact", "version", "viewer_path", "viewer_url")
    ARTIFACT_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    VIEWER_PATH_FIELD_NUMBER: _ClassVar[int]
    VIEWER_URL_FIELD_NUMBER: _ClassVar[int]
    artifact: ArtifactSummary
    version: ArtifactVersionInfo
    viewer_path: str
    viewer_url: str
    def __init__(self, artifact: _Optional[_Union[ArtifactSummary, _Mapping]] = ..., version: _Optional[_Union[ArtifactVersionInfo, _Mapping]] = ..., viewer_path: _Optional[str] = ..., viewer_url: _Optional[str] = ...) -> None: ...

class AbortArtifactUploadRequest(_message.Message):
    __slots__ = ("upload_id",)
    UPLOAD_ID_FIELD_NUMBER: _ClassVar[int]
    upload_id: str
    def __init__(self, upload_id: _Optional[str] = ...) -> None: ...

class AbortArtifactUploadResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class GetArtifactVersionRequest(_message.Message):
    __slots__ = ("artifact_id", "version_number")
    ARTIFACT_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_NUMBER_FIELD_NUMBER: _ClassVar[int]
    artifact_id: str
    version_number: int
    def __init__(self, artifact_id: _Optional[str] = ..., version_number: _Optional[int] = ...) -> None: ...

class GetArtifactVersionResponse(_message.Message):
    __slots__ = ("artifact", "version", "versions", "can_share", "org_name", "org_slug")
    ARTIFACT_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    VERSIONS_FIELD_NUMBER: _ClassVar[int]
    CAN_SHARE_FIELD_NUMBER: _ClassVar[int]
    ORG_NAME_FIELD_NUMBER: _ClassVar[int]
    ORG_SLUG_FIELD_NUMBER: _ClassVar[int]
    artifact: ArtifactSummary
    version: ArtifactVersionInfo
    versions: _containers.RepeatedCompositeFieldContainer[ArtifactVersionInfo]
    can_share: bool
    org_name: str
    org_slug: str
    def __init__(self, artifact: _Optional[_Union[ArtifactSummary, _Mapping]] = ..., version: _Optional[_Union[ArtifactVersionInfo, _Mapping]] = ..., versions: _Optional[_Iterable[_Union[ArtifactVersionInfo, _Mapping]]] = ..., can_share: bool = ..., org_name: _Optional[str] = ..., org_slug: _Optional[str] = ...) -> None: ...

class DownloadArtifactVersionRequest(_message.Message):
    __slots__ = ("artifact_id", "version_number")
    ARTIFACT_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_NUMBER_FIELD_NUMBER: _ClassVar[int]
    artifact_id: str
    version_number: int
    def __init__(self, artifact_id: _Optional[str] = ..., version_number: _Optional[int] = ...) -> None: ...

class DownloadArtifactVersionResponse(_message.Message):
    __slots__ = ("info", "chunk")
    INFO_FIELD_NUMBER: _ClassVar[int]
    CHUNK_FIELD_NUMBER: _ClassVar[int]
    info: ArtifactVersionInfo
    chunk: bytes
    def __init__(self, info: _Optional[_Union[ArtifactVersionInfo, _Mapping]] = ..., chunk: _Optional[bytes] = ...) -> None: ...

class ListArtifactsRequest(_message.Message):
    __slots__ = ("org_id", "source_environment_id", "limit")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    source_environment_id: str
    limit: int
    def __init__(self, org_id: _Optional[str] = ..., source_environment_id: _Optional[str] = ..., limit: _Optional[int] = ...) -> None: ...

class ListArtifactsResponse(_message.Message):
    __slots__ = ("artifacts",)
    ARTIFACTS_FIELD_NUMBER: _ClassVar[int]
    artifacts: _containers.RepeatedCompositeFieldContainer[ArtifactSummary]
    def __init__(self, artifacts: _Optional[_Iterable[_Union[ArtifactSummary, _Mapping]]] = ...) -> None: ...

class UpdateArtifactVisibilityRequest(_message.Message):
    __slots__ = ("artifact_id", "visibility")
    ARTIFACT_ID_FIELD_NUMBER: _ClassVar[int]
    VISIBILITY_FIELD_NUMBER: _ClassVar[int]
    artifact_id: str
    visibility: ArtifactVisibility
    def __init__(self, artifact_id: _Optional[str] = ..., visibility: _Optional[_Union[ArtifactVisibility, str]] = ...) -> None: ...

class UpdateArtifactVisibilityResponse(_message.Message):
    __slots__ = ("artifact",)
    ARTIFACT_FIELD_NUMBER: _ClassVar[int]
    artifact: ArtifactSummary
    def __init__(self, artifact: _Optional[_Union[ArtifactSummary, _Mapping]] = ...) -> None: ...

class SendArtifactToSandboxRequest(_message.Message):
    __slots__ = ("artifact_id", "version_number", "target_environment_id", "destination_path")
    ARTIFACT_ID_FIELD_NUMBER: _ClassVar[int]
    VERSION_NUMBER_FIELD_NUMBER: _ClassVar[int]
    TARGET_ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    DESTINATION_PATH_FIELD_NUMBER: _ClassVar[int]
    artifact_id: str
    version_number: int
    target_environment_id: str
    destination_path: str
    def __init__(self, artifact_id: _Optional[str] = ..., version_number: _Optional[int] = ..., target_environment_id: _Optional[str] = ..., destination_path: _Optional[str] = ...) -> None: ...

class SendArtifactToSandboxResponse(_message.Message):
    __slots__ = ("target_environment_id", "destination_path", "bytes_written", "sha256")
    TARGET_ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    DESTINATION_PATH_FIELD_NUMBER: _ClassVar[int]
    BYTES_WRITTEN_FIELD_NUMBER: _ClassVar[int]
    SHA256_FIELD_NUMBER: _ClassVar[int]
    target_environment_id: str
    destination_path: str
    bytes_written: int
    sha256: str
    def __init__(self, target_environment_id: _Optional[str] = ..., destination_path: _Optional[str] = ..., bytes_written: _Optional[int] = ..., sha256: _Optional[str] = ...) -> None: ...

class DeleteArtifactRequest(_message.Message):
    __slots__ = ("artifact_id",)
    ARTIFACT_ID_FIELD_NUMBER: _ClassVar[int]
    artifact_id: str
    def __init__(self, artifact_id: _Optional[str] = ...) -> None: ...

class DeleteArtifactResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...
