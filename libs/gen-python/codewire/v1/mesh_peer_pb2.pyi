from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class MeshNetworkAccess(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MESH_NETWORK_ACCESS_UNSPECIFIED: _ClassVar[MeshNetworkAccess]
    MESH_NETWORK_ACCESS_PORTS: _ClassVar[MeshNetworkAccess]
    MESH_NETWORK_ACCESS_MANAGED: _ClassVar[MeshNetworkAccess]
    MESH_NETWORK_ACCESS_COMMANDS: _ClassVar[MeshNetworkAccess]

class MeshPeerPlacement(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MESH_PEER_PLACEMENT_UNSPECIFIED: _ClassVar[MeshPeerPlacement]
    MESH_PEER_PLACEMENT_CLOUD: _ClassVar[MeshPeerPlacement]
    MESH_PEER_PLACEMENT_HOST_VM: _ClassVar[MeshPeerPlacement]
    MESH_PEER_PLACEMENT_LOCAL_VM: _ClassVar[MeshPeerPlacement]
    MESH_PEER_PLACEMENT_HOST: _ClassVar[MeshPeerPlacement]

class MeshMessageState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MESH_MESSAGE_STATE_UNSPECIFIED: _ClassVar[MeshMessageState]
    MESH_MESSAGE_STATE_ACCEPTED: _ClassVar[MeshMessageState]
    MESH_MESSAGE_STATE_RUNNING: _ClassVar[MeshMessageState]
    MESH_MESSAGE_STATE_COMPLETED: _ClassVar[MeshMessageState]
    MESH_MESSAGE_STATE_ERROR: _ClassVar[MeshMessageState]
    MESH_MESSAGE_STATE_INTERRUPTED: _ClassVar[MeshMessageState]
    MESH_MESSAGE_STATE_UNKNOWN: _ClassVar[MeshMessageState]

class MeshReportStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MESH_REPORT_STATUS_UNSPECIFIED: _ClassVar[MeshReportStatus]
    MESH_REPORT_STATUS_DONE: _ClassVar[MeshReportStatus]
    MESH_REPORT_STATUS_BLOCKED: _ClassVar[MeshReportStatus]
    MESH_REPORT_STATUS_WAITING: _ClassVar[MeshReportStatus]
    MESH_REPORT_STATUS_PROGRESS: _ClassVar[MeshReportStatus]
    MESH_REPORT_STATUS_FAILED: _ClassVar[MeshReportStatus]
MESH_NETWORK_ACCESS_UNSPECIFIED: MeshNetworkAccess
MESH_NETWORK_ACCESS_PORTS: MeshNetworkAccess
MESH_NETWORK_ACCESS_MANAGED: MeshNetworkAccess
MESH_NETWORK_ACCESS_COMMANDS: MeshNetworkAccess
MESH_PEER_PLACEMENT_UNSPECIFIED: MeshPeerPlacement
MESH_PEER_PLACEMENT_CLOUD: MeshPeerPlacement
MESH_PEER_PLACEMENT_HOST_VM: MeshPeerPlacement
MESH_PEER_PLACEMENT_LOCAL_VM: MeshPeerPlacement
MESH_PEER_PLACEMENT_HOST: MeshPeerPlacement
MESH_MESSAGE_STATE_UNSPECIFIED: MeshMessageState
MESH_MESSAGE_STATE_ACCEPTED: MeshMessageState
MESH_MESSAGE_STATE_RUNNING: MeshMessageState
MESH_MESSAGE_STATE_COMPLETED: MeshMessageState
MESH_MESSAGE_STATE_ERROR: MeshMessageState
MESH_MESSAGE_STATE_INTERRUPTED: MeshMessageState
MESH_MESSAGE_STATE_UNKNOWN: MeshMessageState
MESH_REPORT_STATUS_UNSPECIFIED: MeshReportStatus
MESH_REPORT_STATUS_DONE: MeshReportStatus
MESH_REPORT_STATUS_BLOCKED: MeshReportStatus
MESH_REPORT_STATUS_WAITING: MeshReportStatus
MESH_REPORT_STATUS_PROGRESS: MeshReportStatus
MESH_REPORT_STATUS_FAILED: MeshReportStatus

class MeshPeerSession(_message.Message):
    __slots__ = ("session_id", "name", "managed", "agent_kind", "state", "busy")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    MANAGED_FIELD_NUMBER: _ClassVar[int]
    AGENT_KIND_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    BUSY_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    name: str
    managed: bool
    agent_kind: str
    state: str
    busy: bool
    def __init__(self, session_id: _Optional[str] = ..., name: _Optional[str] = ..., managed: bool = ..., agent_kind: _Optional[str] = ..., state: _Optional[str] = ..., busy: bool = ...) -> None: ...

class MeshPeer(_message.Message):
    __slots__ = ("peer_id", "node_name", "placement", "host_name", "online", "is_self", "effective_access", "sessions")
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    NODE_NAME_FIELD_NUMBER: _ClassVar[int]
    PLACEMENT_FIELD_NUMBER: _ClassVar[int]
    HOST_NAME_FIELD_NUMBER: _ClassVar[int]
    ONLINE_FIELD_NUMBER: _ClassVar[int]
    IS_SELF_FIELD_NUMBER: _ClassVar[int]
    EFFECTIVE_ACCESS_FIELD_NUMBER: _ClassVar[int]
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    peer_id: str
    node_name: str
    placement: MeshPeerPlacement
    host_name: str
    online: bool
    is_self: bool
    effective_access: MeshNetworkAccess
    sessions: _containers.RepeatedCompositeFieldContainer[MeshPeerSession]
    def __init__(self, peer_id: _Optional[str] = ..., node_name: _Optional[str] = ..., placement: _Optional[_Union[MeshPeerPlacement, str]] = ..., host_name: _Optional[str] = ..., online: bool = ..., is_self: bool = ..., effective_access: _Optional[_Union[MeshNetworkAccess, str]] = ..., sessions: _Optional[_Iterable[_Union[MeshPeerSession, _Mapping]]] = ...) -> None: ...

class MeshPeerMessage(_message.Message):
    __slots__ = ("message_id", "request_id", "from_peer_id", "from_peer_name", "from_session_id", "to_peer_id", "to_peer_name", "to_session_id", "to_session_name", "delivery", "state", "reply_text", "error_reason", "hop_count", "created_at", "settled_at", "status", "metadata", "seq", "acked")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    MESSAGE_ID_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    FROM_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    FROM_PEER_NAME_FIELD_NUMBER: _ClassVar[int]
    FROM_SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    TO_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    TO_PEER_NAME_FIELD_NUMBER: _ClassVar[int]
    TO_SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    TO_SESSION_NAME_FIELD_NUMBER: _ClassVar[int]
    DELIVERY_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    REPLY_TEXT_FIELD_NUMBER: _ClassVar[int]
    ERROR_REASON_FIELD_NUMBER: _ClassVar[int]
    HOP_COUNT_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    SETTLED_AT_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    ACKED_FIELD_NUMBER: _ClassVar[int]
    message_id: str
    request_id: str
    from_peer_id: str
    from_peer_name: str
    from_session_id: str
    to_peer_id: str
    to_peer_name: str
    to_session_id: str
    to_session_name: str
    delivery: str
    state: MeshMessageState
    reply_text: str
    error_reason: str
    hop_count: int
    created_at: _timestamp_pb2.Timestamp
    settled_at: _timestamp_pb2.Timestamp
    status: MeshReportStatus
    metadata: _containers.ScalarMap[str, str]
    seq: int
    acked: bool
    def __init__(self, message_id: _Optional[str] = ..., request_id: _Optional[str] = ..., from_peer_id: _Optional[str] = ..., from_peer_name: _Optional[str] = ..., from_session_id: _Optional[str] = ..., to_peer_id: _Optional[str] = ..., to_peer_name: _Optional[str] = ..., to_session_id: _Optional[str] = ..., to_session_name: _Optional[str] = ..., delivery: _Optional[str] = ..., state: _Optional[_Union[MeshMessageState, str]] = ..., reply_text: _Optional[str] = ..., error_reason: _Optional[str] = ..., hop_count: _Optional[int] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., settled_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., status: _Optional[_Union[MeshReportStatus, str]] = ..., metadata: _Optional[_Mapping[str, str]] = ..., seq: _Optional[int] = ..., acked: bool = ...) -> None: ...

class MeshInboxEntry(_message.Message):
    __slots__ = ("message_id", "action", "state", "from_peer_name", "from_session_id", "text", "reply_text", "error_reason", "created_at", "updated_at", "status", "metadata", "seq", "acked")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    MESSAGE_ID_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    FROM_PEER_NAME_FIELD_NUMBER: _ClassVar[int]
    FROM_SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    TEXT_FIELD_NUMBER: _ClassVar[int]
    REPLY_TEXT_FIELD_NUMBER: _ClassVar[int]
    ERROR_REASON_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    ACKED_FIELD_NUMBER: _ClassVar[int]
    message_id: str
    action: str
    state: MeshMessageState
    from_peer_name: str
    from_session_id: str
    text: str
    reply_text: str
    error_reason: str
    created_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    status: MeshReportStatus
    metadata: _containers.ScalarMap[str, str]
    seq: int
    acked: bool
    def __init__(self, message_id: _Optional[str] = ..., action: _Optional[str] = ..., state: _Optional[_Union[MeshMessageState, str]] = ..., from_peer_name: _Optional[str] = ..., from_session_id: _Optional[str] = ..., text: _Optional[str] = ..., reply_text: _Optional[str] = ..., error_reason: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., status: _Optional[_Union[MeshReportStatus, str]] = ..., metadata: _Optional[_Mapping[str, str]] = ..., seq: _Optional[int] = ..., acked: bool = ...) -> None: ...

class ListMeshPeersRequest(_message.Message):
    __slots__ = ("org_id", "network_id", "page_size", "page_token", "from_local_peer_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    FROM_LOCAL_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    page_size: int
    page_token: str
    from_local_peer_id: str
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ..., page_size: _Optional[int] = ..., page_token: _Optional[str] = ..., from_local_peer_id: _Optional[str] = ...) -> None: ...

class ListMeshPeersResponse(_message.Message):
    __slots__ = ("network_id", "network_access", "peers", "next_page_token")
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ACCESS_FIELD_NUMBER: _ClassVar[int]
    PEERS_FIELD_NUMBER: _ClassVar[int]
    NEXT_PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    network_id: str
    network_access: MeshNetworkAccess
    peers: _containers.RepeatedCompositeFieldContainer[MeshPeer]
    next_page_token: str
    def __init__(self, network_id: _Optional[str] = ..., network_access: _Optional[_Union[MeshNetworkAccess, str]] = ..., peers: _Optional[_Iterable[_Union[MeshPeer, _Mapping]]] = ..., next_page_token: _Optional[str] = ...) -> None: ...

class SendMeshMessageRequest(_message.Message):
    __slots__ = ("org_id", "target_peer", "target_session", "text", "request_id", "reply_to", "notify_sender_session", "allow_terminal", "from_local_peer_id", "report", "status", "metadata", "network_id")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_FIELD_NUMBER: _ClassVar[int]
    TARGET_SESSION_FIELD_NUMBER: _ClassVar[int]
    TEXT_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    REPLY_TO_FIELD_NUMBER: _ClassVar[int]
    NOTIFY_SENDER_SESSION_FIELD_NUMBER: _ClassVar[int]
    ALLOW_TERMINAL_FIELD_NUMBER: _ClassVar[int]
    FROM_LOCAL_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    REPORT_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    target_peer: str
    target_session: str
    text: str
    request_id: str
    reply_to: str
    notify_sender_session: str
    allow_terminal: bool
    from_local_peer_id: str
    report: bool
    status: MeshReportStatus
    metadata: _containers.ScalarMap[str, str]
    network_id: str
    def __init__(self, org_id: _Optional[str] = ..., target_peer: _Optional[str] = ..., target_session: _Optional[str] = ..., text: _Optional[str] = ..., request_id: _Optional[str] = ..., reply_to: _Optional[str] = ..., notify_sender_session: _Optional[str] = ..., allow_terminal: bool = ..., from_local_peer_id: _Optional[str] = ..., report: bool = ..., status: _Optional[_Union[MeshReportStatus, str]] = ..., metadata: _Optional[_Mapping[str, str]] = ..., network_id: _Optional[str] = ...) -> None: ...

class SendMeshMessageResponse(_message.Message):
    __slots__ = ("message",)
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    message: MeshPeerMessage
    def __init__(self, message: _Optional[_Union[MeshPeerMessage, _Mapping]] = ...) -> None: ...

class GetMeshMessageRequest(_message.Message):
    __slots__ = ("org_id", "message_id", "wait_up_to_seconds", "from_local_peer_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_ID_FIELD_NUMBER: _ClassVar[int]
    WAIT_UP_TO_SECONDS_FIELD_NUMBER: _ClassVar[int]
    FROM_LOCAL_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    message_id: str
    wait_up_to_seconds: int
    from_local_peer_id: str
    def __init__(self, org_id: _Optional[str] = ..., message_id: _Optional[str] = ..., wait_up_to_seconds: _Optional[int] = ..., from_local_peer_id: _Optional[str] = ...) -> None: ...

class GetMeshMessageResponse(_message.Message):
    __slots__ = ("message",)
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    message: MeshPeerMessage
    def __init__(self, message: _Optional[_Union[MeshPeerMessage, _Mapping]] = ...) -> None: ...

class ListSelfSessionsRequest(_message.Message):
    __slots__ = ("org_id", "page_size", "page_token")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    page_size: int
    page_token: str
    def __init__(self, org_id: _Optional[str] = ..., page_size: _Optional[int] = ..., page_token: _Optional[str] = ...) -> None: ...

class ListSelfSessionsResponse(_message.Message):
    __slots__ = ("sessions", "next_page_token")
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    NEXT_PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    sessions: _containers.RepeatedCompositeFieldContainer[MeshPeerSession]
    next_page_token: str
    def __init__(self, sessions: _Optional[_Iterable[_Union[MeshPeerSession, _Mapping]]] = ..., next_page_token: _Optional[str] = ...) -> None: ...

class ReadSelfInboxRequest(_message.Message):
    __slots__ = ("org_id", "session_id", "limit", "unread_only", "all_sessions", "status_filter", "from_peer_filter", "from_local_peer_id", "target_peer_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    UNREAD_ONLY_FIELD_NUMBER: _ClassVar[int]
    ALL_SESSIONS_FIELD_NUMBER: _ClassVar[int]
    STATUS_FILTER_FIELD_NUMBER: _ClassVar[int]
    FROM_PEER_FILTER_FIELD_NUMBER: _ClassVar[int]
    FROM_LOCAL_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    session_id: str
    limit: int
    unread_only: bool
    all_sessions: bool
    status_filter: MeshReportStatus
    from_peer_filter: str
    from_local_peer_id: str
    target_peer_id: str
    def __init__(self, org_id: _Optional[str] = ..., session_id: _Optional[str] = ..., limit: _Optional[int] = ..., unread_only: bool = ..., all_sessions: bool = ..., status_filter: _Optional[_Union[MeshReportStatus, str]] = ..., from_peer_filter: _Optional[str] = ..., from_local_peer_id: _Optional[str] = ..., target_peer_id: _Optional[str] = ...) -> None: ...

class ReadSelfInboxResponse(_message.Message):
    __slots__ = ("session_id", "session_name", "entries", "acked_through_seq")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_NAME_FIELD_NUMBER: _ClassVar[int]
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    ACKED_THROUGH_SEQ_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    session_name: str
    entries: _containers.RepeatedCompositeFieldContainer[MeshInboxEntry]
    acked_through_seq: int
    def __init__(self, session_id: _Optional[str] = ..., session_name: _Optional[str] = ..., entries: _Optional[_Iterable[_Union[MeshInboxEntry, _Mapping]]] = ..., acked_through_seq: _Optional[int] = ...) -> None: ...

class WaitMeshEventsRequest(_message.Message):
    __slots__ = ("org_id", "message_ids", "watch_inbox", "all_sessions", "session_id", "status_filter", "from_peer_filter", "wait_up_to_seconds", "from_local_peer_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_IDS_FIELD_NUMBER: _ClassVar[int]
    WATCH_INBOX_FIELD_NUMBER: _ClassVar[int]
    ALL_SESSIONS_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FILTER_FIELD_NUMBER: _ClassVar[int]
    FROM_PEER_FILTER_FIELD_NUMBER: _ClassVar[int]
    WAIT_UP_TO_SECONDS_FIELD_NUMBER: _ClassVar[int]
    FROM_LOCAL_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    message_ids: _containers.RepeatedScalarFieldContainer[str]
    watch_inbox: bool
    all_sessions: bool
    session_id: str
    status_filter: MeshReportStatus
    from_peer_filter: str
    wait_up_to_seconds: int
    from_local_peer_id: str
    def __init__(self, org_id: _Optional[str] = ..., message_ids: _Optional[_Iterable[str]] = ..., watch_inbox: bool = ..., all_sessions: bool = ..., session_id: _Optional[str] = ..., status_filter: _Optional[_Union[MeshReportStatus, str]] = ..., from_peer_filter: _Optional[str] = ..., wait_up_to_seconds: _Optional[int] = ..., from_local_peer_id: _Optional[str] = ...) -> None: ...

class WaitMeshEventsResponse(_message.Message):
    __slots__ = ("settled_messages", "inbox_entries", "timed_out")
    SETTLED_MESSAGES_FIELD_NUMBER: _ClassVar[int]
    INBOX_ENTRIES_FIELD_NUMBER: _ClassVar[int]
    TIMED_OUT_FIELD_NUMBER: _ClassVar[int]
    settled_messages: _containers.RepeatedCompositeFieldContainer[MeshPeerMessage]
    inbox_entries: _containers.RepeatedCompositeFieldContainer[MeshInboxEntry]
    timed_out: bool
    def __init__(self, settled_messages: _Optional[_Iterable[_Union[MeshPeerMessage, _Mapping]]] = ..., inbox_entries: _Optional[_Iterable[_Union[MeshInboxEntry, _Mapping]]] = ..., timed_out: bool = ...) -> None: ...

class AckSelfInboxRequest(_message.Message):
    __slots__ = ("org_id", "session_id", "all_sessions", "message_ids", "ack_all", "through_seq", "from_local_peer_id", "target_peer_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    ALL_SESSIONS_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_IDS_FIELD_NUMBER: _ClassVar[int]
    ACK_ALL_FIELD_NUMBER: _ClassVar[int]
    THROUGH_SEQ_FIELD_NUMBER: _ClassVar[int]
    FROM_LOCAL_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    session_id: str
    all_sessions: bool
    message_ids: _containers.RepeatedScalarFieldContainer[str]
    ack_all: bool
    through_seq: int
    from_local_peer_id: str
    target_peer_id: str
    def __init__(self, org_id: _Optional[str] = ..., session_id: _Optional[str] = ..., all_sessions: bool = ..., message_ids: _Optional[_Iterable[str]] = ..., ack_all: bool = ..., through_seq: _Optional[int] = ..., from_local_peer_id: _Optional[str] = ..., target_peer_id: _Optional[str] = ...) -> None: ...

class AckSelfInboxResponse(_message.Message):
    __slots__ = ("acked_through_seq", "acked_count")
    ACKED_THROUGH_SEQ_FIELD_NUMBER: _ClassVar[int]
    ACKED_COUNT_FIELD_NUMBER: _ClassVar[int]
    acked_through_seq: int
    acked_count: int
    def __init__(self, acked_through_seq: _Optional[int] = ..., acked_count: _Optional[int] = ...) -> None: ...

class ExecMeshPeerCommandRequest(_message.Message):
    __slots__ = ("org_id", "target_peer", "command", "working_dir", "timeout_seconds", "from_local_peer_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    WORKING_DIR_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    FROM_LOCAL_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    target_peer: str
    command: _containers.RepeatedScalarFieldContainer[str]
    working_dir: str
    timeout_seconds: int
    from_local_peer_id: str
    def __init__(self, org_id: _Optional[str] = ..., target_peer: _Optional[str] = ..., command: _Optional[_Iterable[str]] = ..., working_dir: _Optional[str] = ..., timeout_seconds: _Optional[int] = ..., from_local_peer_id: _Optional[str] = ...) -> None: ...

class ExecMeshPeerCommandResponse(_message.Message):
    __slots__ = ("exit_code", "stdout", "stderr", "truncated")
    EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    STDOUT_FIELD_NUMBER: _ClassVar[int]
    STDERR_FIELD_NUMBER: _ClassVar[int]
    TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    exit_code: int
    stdout: bytes
    stderr: bytes
    truncated: bool
    def __init__(self, exit_code: _Optional[int] = ..., stdout: _Optional[bytes] = ..., stderr: _Optional[bytes] = ..., truncated: bool = ...) -> None: ...

class LaunchMeshPeerSessionRequest(_message.Message):
    __slots__ = ("org_id", "target_peer", "name", "command", "working_dir", "pty", "from_local_peer_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    WORKING_DIR_FIELD_NUMBER: _ClassVar[int]
    PTY_FIELD_NUMBER: _ClassVar[int]
    FROM_LOCAL_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    target_peer: str
    name: str
    command: _containers.RepeatedScalarFieldContainer[str]
    working_dir: str
    pty: bool
    from_local_peer_id: str
    def __init__(self, org_id: _Optional[str] = ..., target_peer: _Optional[str] = ..., name: _Optional[str] = ..., command: _Optional[_Iterable[str]] = ..., working_dir: _Optional[str] = ..., pty: bool = ..., from_local_peer_id: _Optional[str] = ...) -> None: ...

class LaunchMeshPeerSessionResponse(_message.Message):
    __slots__ = ("session",)
    SESSION_FIELD_NUMBER: _ClassVar[int]
    session: MeshPeerSession
    def __init__(self, session: _Optional[_Union[MeshPeerSession, _Mapping]] = ...) -> None: ...

class GetMeshNetworkPolicyRequest(_message.Message):
    __slots__ = ("org_id", "network_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ...) -> None: ...

class GetMeshNetworkPolicyResponse(_message.Message):
    __slots__ = ("org_id", "network_id", "peer_access")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ACCESS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    peer_access: MeshNetworkAccess
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ..., peer_access: _Optional[_Union[MeshNetworkAccess, str]] = ...) -> None: ...

class UpdateMeshNetworkPolicyRequest(_message.Message):
    __slots__ = ("org_id", "network_id", "peer_access")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ACCESS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    peer_access: MeshNetworkAccess
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ..., peer_access: _Optional[_Union[MeshNetworkAccess, str]] = ...) -> None: ...

class UpdateMeshNetworkPolicyResponse(_message.Message):
    __slots__ = ("org_id", "network_id", "peer_access")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ACCESS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    peer_access: MeshNetworkAccess
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ..., peer_access: _Optional[_Union[MeshNetworkAccess, str]] = ...) -> None: ...

class MeshNetworkSummary(_message.Message):
    __slots__ = ("network_id", "peer_access", "attached_count", "online_count")
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ACCESS_FIELD_NUMBER: _ClassVar[int]
    ATTACHED_COUNT_FIELD_NUMBER: _ClassVar[int]
    ONLINE_COUNT_FIELD_NUMBER: _ClassVar[int]
    network_id: str
    peer_access: MeshNetworkAccess
    attached_count: int
    online_count: int
    def __init__(self, network_id: _Optional[str] = ..., peer_access: _Optional[_Union[MeshNetworkAccess, str]] = ..., attached_count: _Optional[int] = ..., online_count: _Optional[int] = ...) -> None: ...

class ListMeshNetworkSummariesRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ListMeshNetworkSummariesResponse(_message.Message):
    __slots__ = ("org_id", "networks")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORKS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    networks: _containers.RepeatedCompositeFieldContainer[MeshNetworkSummary]
    def __init__(self, org_id: _Optional[str] = ..., networks: _Optional[_Iterable[_Union[MeshNetworkSummary, _Mapping]]] = ...) -> None: ...

class HeartbeatLocalMeshPeerRequest(_message.Message):
    __slots__ = ("org_id", "network_id", "peer_id", "node_name", "placement", "session_id", "generation", "network_access", "sessions", "disconnect")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    NODE_NAME_FIELD_NUMBER: _ClassVar[int]
    PLACEMENT_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    GENERATION_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ACCESS_FIELD_NUMBER: _ClassVar[int]
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    DISCONNECT_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    peer_id: str
    node_name: str
    placement: MeshPeerPlacement
    session_id: str
    generation: int
    network_access: MeshNetworkAccess
    sessions: _containers.RepeatedCompositeFieldContainer[MeshPeerSession]
    disconnect: bool
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ..., peer_id: _Optional[str] = ..., node_name: _Optional[str] = ..., placement: _Optional[_Union[MeshPeerPlacement, str]] = ..., session_id: _Optional[str] = ..., generation: _Optional[int] = ..., network_access: _Optional[_Union[MeshNetworkAccess, str]] = ..., sessions: _Optional[_Iterable[_Union[MeshPeerSession, _Mapping]]] = ..., disconnect: bool = ...) -> None: ...

class HeartbeatLocalMeshPeerResponse(_message.Message):
    __slots__ = ("network_access", "effective_access", "capabilities")
    NETWORK_ACCESS_FIELD_NUMBER: _ClassVar[int]
    EFFECTIVE_ACCESS_FIELD_NUMBER: _ClassVar[int]
    CAPABILITIES_FIELD_NUMBER: _ClassVar[int]
    network_access: MeshNetworkAccess
    effective_access: MeshNetworkAccess
    capabilities: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, network_access: _Optional[_Union[MeshNetworkAccess, str]] = ..., effective_access: _Optional[_Union[MeshNetworkAccess, str]] = ..., capabilities: _Optional[_Iterable[str]] = ...) -> None: ...

class PollLocalMeshPeerTaskRequest(_message.Message):
    __slots__ = ("org_id", "peer_id", "session_id", "wait_up_to_seconds")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    WAIT_UP_TO_SECONDS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    peer_id: str
    session_id: str
    wait_up_to_seconds: int
    def __init__(self, org_id: _Optional[str] = ..., peer_id: _Optional[str] = ..., session_id: _Optional[str] = ..., wait_up_to_seconds: _Optional[int] = ...) -> None: ...

class PollLocalMeshPeerTaskResponse(_message.Message):
    __slots__ = ("task",)
    TASK_FIELD_NUMBER: _ClassVar[int]
    task: LocalMeshPeerTask
    def __init__(self, task: _Optional[_Union[LocalMeshPeerTask, _Mapping]] = ...) -> None: ...

class LocalMeshPeerTask(_message.Message):
    __slots__ = ("task_id", "deliver_managed", "send_terminal", "read_managed_record", "deliver_reply", "exec_command", "launch_session", "deliver_mailbox", "read_mailbox")
    TASK_ID_FIELD_NUMBER: _ClassVar[int]
    DELIVER_MANAGED_FIELD_NUMBER: _ClassVar[int]
    SEND_TERMINAL_FIELD_NUMBER: _ClassVar[int]
    READ_MANAGED_RECORD_FIELD_NUMBER: _ClassVar[int]
    DELIVER_REPLY_FIELD_NUMBER: _ClassVar[int]
    EXEC_COMMAND_FIELD_NUMBER: _ClassVar[int]
    LAUNCH_SESSION_FIELD_NUMBER: _ClassVar[int]
    DELIVER_MAILBOX_FIELD_NUMBER: _ClassVar[int]
    READ_MAILBOX_FIELD_NUMBER: _ClassVar[int]
    task_id: str
    deliver_managed: LocalMeshDeliverManagedTask
    send_terminal: LocalMeshSendTerminalTask
    read_managed_record: LocalMeshReadManagedRecordTask
    deliver_reply: LocalMeshDeliverReplyTask
    exec_command: LocalMeshExecCommandTask
    launch_session: LocalMeshLaunchSessionTask
    deliver_mailbox: LocalMeshDeliverMailboxTask
    read_mailbox: LocalMeshReadMailboxTask
    def __init__(self, task_id: _Optional[str] = ..., deliver_managed: _Optional[_Union[LocalMeshDeliverManagedTask, _Mapping]] = ..., send_terminal: _Optional[_Union[LocalMeshSendTerminalTask, _Mapping]] = ..., read_managed_record: _Optional[_Union[LocalMeshReadManagedRecordTask, _Mapping]] = ..., deliver_reply: _Optional[_Union[LocalMeshDeliverReplyTask, _Mapping]] = ..., exec_command: _Optional[_Union[LocalMeshExecCommandTask, _Mapping]] = ..., launch_session: _Optional[_Union[LocalMeshLaunchSessionTask, _Mapping]] = ..., deliver_mailbox: _Optional[_Union[LocalMeshDeliverMailboxTask, _Mapping]] = ..., read_mailbox: _Optional[_Union[LocalMeshReadMailboxTask, _Mapping]] = ...) -> None: ...

class LocalMeshDeliverManagedTask(_message.Message):
    __slots__ = ("message_id", "target_session", "framed_text")
    MESSAGE_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_SESSION_FIELD_NUMBER: _ClassVar[int]
    FRAMED_TEXT_FIELD_NUMBER: _ClassVar[int]
    message_id: str
    target_session: str
    framed_text: str
    def __init__(self, message_id: _Optional[str] = ..., target_session: _Optional[str] = ..., framed_text: _Optional[str] = ...) -> None: ...

class LocalMeshSendTerminalTask(_message.Message):
    __slots__ = ("target_session", "framed_text")
    TARGET_SESSION_FIELD_NUMBER: _ClassVar[int]
    FRAMED_TEXT_FIELD_NUMBER: _ClassVar[int]
    target_session: str
    framed_text: str
    def __init__(self, target_session: _Optional[str] = ..., framed_text: _Optional[str] = ...) -> None: ...

class LocalMeshReadManagedRecordTask(_message.Message):
    __slots__ = ("message_id", "session_id", "driver_id")
    MESSAGE_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    DRIVER_ID_FIELD_NUMBER: _ClassVar[int]
    message_id: str
    session_id: str
    driver_id: str
    def __init__(self, message_id: _Optional[str] = ..., session_id: _Optional[str] = ..., driver_id: _Optional[str] = ...) -> None: ...

class LocalMeshDeliverReplyTask(_message.Message):
    __slots__ = ("session_id", "framed_notification")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    FRAMED_NOTIFICATION_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    framed_notification: str
    def __init__(self, session_id: _Optional[str] = ..., framed_notification: _Optional[str] = ...) -> None: ...

class LocalMeshExecCommandTask(_message.Message):
    __slots__ = ("command", "working_dir", "timeout_seconds")
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    WORKING_DIR_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    command: _containers.RepeatedScalarFieldContainer[str]
    working_dir: str
    timeout_seconds: int
    def __init__(self, command: _Optional[_Iterable[str]] = ..., working_dir: _Optional[str] = ..., timeout_seconds: _Optional[int] = ...) -> None: ...

class LocalMeshLaunchSessionTask(_message.Message):
    __slots__ = ("name", "command", "working_dir", "pty")
    NAME_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    WORKING_DIR_FIELD_NUMBER: _ClassVar[int]
    PTY_FIELD_NUMBER: _ClassVar[int]
    name: str
    command: _containers.RepeatedScalarFieldContainer[str]
    working_dir: str
    pty: bool
    def __init__(self, name: _Optional[str] = ..., command: _Optional[_Iterable[str]] = ..., working_dir: _Optional[str] = ..., pty: bool = ...) -> None: ...

class LocalMeshDeliverMailboxTask(_message.Message):
    __slots__ = ("message_id", "seq", "from_peer_name", "from_session_id", "status", "text", "metadata")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    MESSAGE_ID_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    FROM_PEER_NAME_FIELD_NUMBER: _ClassVar[int]
    FROM_SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    TEXT_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    message_id: str
    seq: int
    from_peer_name: str
    from_session_id: str
    status: MeshReportStatus
    text: str
    metadata: _containers.ScalarMap[str, str]
    def __init__(self, message_id: _Optional[str] = ..., seq: _Optional[int] = ..., from_peer_name: _Optional[str] = ..., from_session_id: _Optional[str] = ..., status: _Optional[_Union[MeshReportStatus, str]] = ..., text: _Optional[str] = ..., metadata: _Optional[_Mapping[str, str]] = ...) -> None: ...

class LocalMeshReadMailboxTask(_message.Message):
    __slots__ = ("limit", "status_filter", "from_peer_filter")
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    STATUS_FILTER_FIELD_NUMBER: _ClassVar[int]
    FROM_PEER_FILTER_FIELD_NUMBER: _ClassVar[int]
    limit: int
    status_filter: MeshReportStatus
    from_peer_filter: str
    def __init__(self, limit: _Optional[int] = ..., status_filter: _Optional[_Union[MeshReportStatus, str]] = ..., from_peer_filter: _Optional[str] = ...) -> None: ...

class CompleteLocalMeshPeerTaskRequest(_message.Message):
    __slots__ = ("org_id", "peer_id", "session_id", "task_id", "error", "deliver_managed", "send_terminal", "read_managed_record", "deliver_reply", "exec_command", "launch_session", "deliver_mailbox", "read_mailbox")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    TASK_ID_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    DELIVER_MANAGED_FIELD_NUMBER: _ClassVar[int]
    SEND_TERMINAL_FIELD_NUMBER: _ClassVar[int]
    READ_MANAGED_RECORD_FIELD_NUMBER: _ClassVar[int]
    DELIVER_REPLY_FIELD_NUMBER: _ClassVar[int]
    EXEC_COMMAND_FIELD_NUMBER: _ClassVar[int]
    LAUNCH_SESSION_FIELD_NUMBER: _ClassVar[int]
    DELIVER_MAILBOX_FIELD_NUMBER: _ClassVar[int]
    READ_MAILBOX_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    peer_id: str
    session_id: str
    task_id: str
    error: str
    deliver_managed: LocalMeshDeliverManagedResult
    send_terminal: LocalMeshSendTerminalResult
    read_managed_record: LocalMeshReadManagedRecordResult
    deliver_reply: LocalMeshDeliverReplyResult
    exec_command: ExecMeshPeerCommandResponse
    launch_session: LaunchMeshPeerSessionResponse
    deliver_mailbox: LocalMeshDeliverMailboxResult
    read_mailbox: LocalMeshReadMailboxResult
    def __init__(self, org_id: _Optional[str] = ..., peer_id: _Optional[str] = ..., session_id: _Optional[str] = ..., task_id: _Optional[str] = ..., error: _Optional[str] = ..., deliver_managed: _Optional[_Union[LocalMeshDeliverManagedResult, _Mapping]] = ..., send_terminal: _Optional[_Union[LocalMeshSendTerminalResult, _Mapping]] = ..., read_managed_record: _Optional[_Union[LocalMeshReadManagedRecordResult, _Mapping]] = ..., deliver_reply: _Optional[_Union[LocalMeshDeliverReplyResult, _Mapping]] = ..., exec_command: _Optional[_Union[ExecMeshPeerCommandResponse, _Mapping]] = ..., launch_session: _Optional[_Union[LaunchMeshPeerSessionResponse, _Mapping]] = ..., deliver_mailbox: _Optional[_Union[LocalMeshDeliverMailboxResult, _Mapping]] = ..., read_mailbox: _Optional[_Union[LocalMeshReadMailboxResult, _Mapping]] = ...) -> None: ...

class LocalMeshDeliverManagedResult(_message.Message):
    __slots__ = ("session_id", "session_name", "driver_id")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_NAME_FIELD_NUMBER: _ClassVar[int]
    DRIVER_ID_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    session_name: str
    driver_id: str
    def __init__(self, session_id: _Optional[str] = ..., session_name: _Optional[str] = ..., driver_id: _Optional[str] = ...) -> None: ...

class LocalMeshSendTerminalResult(_message.Message):
    __slots__ = ("session_id", "session_name")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_NAME_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    session_name: str
    def __init__(self, session_id: _Optional[str] = ..., session_name: _Optional[str] = ...) -> None: ...

class LocalMeshReadManagedRecordResult(_message.Message):
    __slots__ = ("found", "state", "reply_text", "error_reason")
    FOUND_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    REPLY_TEXT_FIELD_NUMBER: _ClassVar[int]
    ERROR_REASON_FIELD_NUMBER: _ClassVar[int]
    found: bool
    state: MeshMessageState
    reply_text: str
    error_reason: str
    def __init__(self, found: bool = ..., state: _Optional[_Union[MeshMessageState, str]] = ..., reply_text: _Optional[str] = ..., error_reason: _Optional[str] = ...) -> None: ...

class LocalMeshDeliverReplyResult(_message.Message):
    __slots__ = ("delivered",)
    DELIVERED_FIELD_NUMBER: _ClassVar[int]
    delivered: bool
    def __init__(self, delivered: bool = ...) -> None: ...

class LocalMeshDeliverMailboxResult(_message.Message):
    __slots__ = ("delivered", "already_present")
    DELIVERED_FIELD_NUMBER: _ClassVar[int]
    ALREADY_PRESENT_FIELD_NUMBER: _ClassVar[int]
    delivered: bool
    already_present: bool
    def __init__(self, delivered: bool = ..., already_present: bool = ...) -> None: ...

class LocalMeshReadMailboxResult(_message.Message):
    __slots__ = ("entries",)
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    entries: _containers.RepeatedCompositeFieldContainer[MeshInboxEntry]
    def __init__(self, entries: _Optional[_Iterable[_Union[MeshInboxEntry, _Mapping]]] = ...) -> None: ...

class CompleteLocalMeshPeerTaskResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...
