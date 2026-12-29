from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CopyFilePhase(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    COPY_FILE_PHASE_UNSPECIFIED: _ClassVar[CopyFilePhase]
    COPY_FILE_PHASE_TRANSFERRING: _ClassVar[CopyFilePhase]
    COPY_FILE_PHASE_VERIFYING: _ClassVar[CopyFilePhase]
COPY_FILE_PHASE_UNSPECIFIED: CopyFilePhase
COPY_FILE_PHASE_TRANSFERRING: CopyFilePhase
COPY_FILE_PHASE_VERIFYING: CopyFilePhase

class ListFilesRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "path", "page_size", "page_token")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    path: str
    page_size: int
    page_token: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., path: _Optional[str] = ..., page_size: _Optional[int] = ..., page_token: _Optional[str] = ...) -> None: ...

class ListFilesResponse(_message.Message):
    __slots__ = ("entries", "next_page_token")
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    NEXT_PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    entries: _containers.RepeatedCompositeFieldContainer[FileEntry]
    next_page_token: str
    def __init__(self, entries: _Optional[_Iterable[_Union[FileEntry, _Mapping]]] = ..., next_page_token: _Optional[str] = ...) -> None: ...

class FileEntry(_message.Message):
    __slots__ = ("name", "size", "is_dir", "mode", "mod_time")
    NAME_FIELD_NUMBER: _ClassVar[int]
    SIZE_FIELD_NUMBER: _ClassVar[int]
    IS_DIR_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    MOD_TIME_FIELD_NUMBER: _ClassVar[int]
    name: str
    size: int
    is_dir: bool
    mode: int
    mod_time: _timestamp_pb2.Timestamp
    def __init__(self, name: _Optional[str] = ..., size: _Optional[int] = ..., is_dir: bool = ..., mode: _Optional[int] = ..., mod_time: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class StatFileRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "path")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    path: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., path: _Optional[str] = ...) -> None: ...

class StatFileResponse(_message.Message):
    __slots__ = ("entry",)
    ENTRY_FIELD_NUMBER: _ClassVar[int]
    entry: FileEntry
    def __init__(self, entry: _Optional[_Union[FileEntry, _Mapping]] = ...) -> None: ...

class DownloadFileRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "path")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    path: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., path: _Optional[str] = ...) -> None: ...

class DownloadFileResponse(_message.Message):
    __slots__ = ("info", "chunk")
    INFO_FIELD_NUMBER: _ClassVar[int]
    CHUNK_FIELD_NUMBER: _ClassVar[int]
    info: FileEntry
    chunk: bytes
    def __init__(self, info: _Optional[_Union[FileEntry, _Mapping]] = ..., chunk: _Optional[bytes] = ...) -> None: ...

class UploadFileRequest(_message.Message):
    __slots__ = ("header", "chunk")
    HEADER_FIELD_NUMBER: _ClassVar[int]
    CHUNK_FIELD_NUMBER: _ClassVar[int]
    header: UploadFileHeader
    chunk: bytes
    def __init__(self, header: _Optional[_Union[UploadFileHeader, _Mapping]] = ..., chunk: _Optional[bytes] = ...) -> None: ...

class UploadFileHeader(_message.Message):
    __slots__ = ("org_id", "environment_id", "path")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    path: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., path: _Optional[str] = ...) -> None: ...

class UploadFileResponse(_message.Message):
    __slots__ = ("path", "size")
    PATH_FIELD_NUMBER: _ClassVar[int]
    SIZE_FIELD_NUMBER: _ClassVar[int]
    path: str
    size: int
    def __init__(self, path: _Optional[str] = ..., size: _Optional[int] = ...) -> None: ...

class UploadFilePartRequest(_message.Message):
    __slots__ = ("header", "chunk")
    HEADER_FIELD_NUMBER: _ClassVar[int]
    CHUNK_FIELD_NUMBER: _ClassVar[int]
    header: UploadFilePartHeader
    chunk: bytes
    def __init__(self, header: _Optional[_Union[UploadFilePartHeader, _Mapping]] = ..., chunk: _Optional[bytes] = ...) -> None: ...

class UploadFilePartHeader(_message.Message):
    __slots__ = ("org_id", "environment_id", "path", "upload_id", "offset", "finish")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    UPLOAD_ID_FIELD_NUMBER: _ClassVar[int]
    OFFSET_FIELD_NUMBER: _ClassVar[int]
    FINISH_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    path: str
    upload_id: str
    offset: int
    finish: bool
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., path: _Optional[str] = ..., upload_id: _Optional[str] = ..., offset: _Optional[int] = ..., finish: bool = ...) -> None: ...

class UploadFilePartResponse(_message.Message):
    __slots__ = ("path", "upload_id", "size", "finished")
    PATH_FIELD_NUMBER: _ClassVar[int]
    UPLOAD_ID_FIELD_NUMBER: _ClassVar[int]
    SIZE_FIELD_NUMBER: _ClassVar[int]
    FINISHED_FIELD_NUMBER: _ClassVar[int]
    path: str
    upload_id: str
    size: int
    finished: bool
    def __init__(self, path: _Optional[str] = ..., upload_id: _Optional[str] = ..., size: _Optional[int] = ..., finished: bool = ...) -> None: ...

class WriteFilesRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "files")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    FILES_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    files: _containers.RepeatedCompositeFieldContainer[WriteFile]
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., files: _Optional[_Iterable[_Union[WriteFile, _Mapping]]] = ...) -> None: ...

class WriteFile(_message.Message):
    __slots__ = ("path", "content")
    PATH_FIELD_NUMBER: _ClassVar[int]
    CONTENT_FIELD_NUMBER: _ClassVar[int]
    path: str
    content: bytes
    def __init__(self, path: _Optional[str] = ..., content: _Optional[bytes] = ...) -> None: ...

class WriteFilesResponse(_message.Message):
    __slots__ = ("files",)
    FILES_FIELD_NUMBER: _ClassVar[int]
    files: _containers.RepeatedCompositeFieldContainer[UploadFileResponse]
    def __init__(self, files: _Optional[_Iterable[_Union[UploadFileResponse, _Mapping]]] = ...) -> None: ...

class MkdirRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "path", "parents", "mode")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    PARENTS_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    path: str
    parents: bool
    mode: int
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., path: _Optional[str] = ..., parents: bool = ..., mode: _Optional[int] = ...) -> None: ...

class MkdirResponse(_message.Message):
    __slots__ = ("path",)
    PATH_FIELD_NUMBER: _ClassVar[int]
    path: str
    def __init__(self, path: _Optional[str] = ...) -> None: ...

class RemoveRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "path", "recursive", "force")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    RECURSIVE_FIELD_NUMBER: _ClassVar[int]
    FORCE_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    path: str
    recursive: bool
    force: bool
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., path: _Optional[str] = ..., recursive: bool = ..., force: bool = ...) -> None: ...

class RemoveResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class CopyFileRequest(_message.Message):
    __slots__ = ("org_id", "source_environment_id", "source_path", "dest_environment_id", "dest_path")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_PATH_FIELD_NUMBER: _ClassVar[int]
    DEST_ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    DEST_PATH_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    source_environment_id: str
    source_path: str
    dest_environment_id: str
    dest_path: str
    def __init__(self, org_id: _Optional[str] = ..., source_environment_id: _Optional[str] = ..., source_path: _Optional[str] = ..., dest_environment_id: _Optional[str] = ..., dest_path: _Optional[str] = ...) -> None: ...

class CopyFileProgress(_message.Message):
    __slots__ = ("bytes_transferred", "total_bytes", "phase")
    BYTES_TRANSFERRED_FIELD_NUMBER: _ClassVar[int]
    TOTAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    PHASE_FIELD_NUMBER: _ClassVar[int]
    bytes_transferred: int
    total_bytes: int
    phase: CopyFilePhase
    def __init__(self, bytes_transferred: _Optional[int] = ..., total_bytes: _Optional[int] = ..., phase: _Optional[_Union[CopyFilePhase, str]] = ...) -> None: ...

class CopyFileCompleted(_message.Message):
    __slots__ = ("source_path", "dest_path", "bytes_transferred", "source_sha256", "dest_sha256")
    SOURCE_PATH_FIELD_NUMBER: _ClassVar[int]
    DEST_PATH_FIELD_NUMBER: _ClassVar[int]
    BYTES_TRANSFERRED_FIELD_NUMBER: _ClassVar[int]
    SOURCE_SHA256_FIELD_NUMBER: _ClassVar[int]
    DEST_SHA256_FIELD_NUMBER: _ClassVar[int]
    source_path: str
    dest_path: str
    bytes_transferred: int
    source_sha256: str
    dest_sha256: str
    def __init__(self, source_path: _Optional[str] = ..., dest_path: _Optional[str] = ..., bytes_transferred: _Optional[int] = ..., source_sha256: _Optional[str] = ..., dest_sha256: _Optional[str] = ...) -> None: ...

class CopyFileResponse(_message.Message):
    __slots__ = ("progress", "completed")
    PROGRESS_FIELD_NUMBER: _ClassVar[int]
    COMPLETED_FIELD_NUMBER: _ClassVar[int]
    progress: CopyFileProgress
    completed: CopyFileCompleted
    def __init__(self, progress: _Optional[_Union[CopyFileProgress, _Mapping]] = ..., completed: _Optional[_Union[CopyFileCompleted, _Mapping]] = ...) -> None: ...
