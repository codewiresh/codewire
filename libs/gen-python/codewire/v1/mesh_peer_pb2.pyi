import datetime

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
    def __init__(self, session_id: _Optional[str] = ..., name: _Optional[str] = ..., managed: _Optional[bool] = ..., agent_kind: _Optional[str] = ..., state: _Optional[str] = ..., busy: _Optional[bool] = ...) -> None: ...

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
    def __init__(self, peer_id: _Optional[str] = ..., node_name: _Optional[str] = ..., placement: _Optional[_Union[MeshPeerPlacement, str]] = ..., host_name: _Optional[str] = ..., online: _Optional[bool] = ..., is_self: _Optional[bool] = ..., effective_access: _Optional[_Union[MeshNetworkAccess, str]] = ..., sessions: _Optional[_Iterable[_Union[MeshPeerSession, _Mapping]]] = ...) -> None: ...

class MeshPeerMessage(_message.Message):
    __slots__ = ("message_id", "request_id", "from_peer_id", "from_peer_name", "from_session_id", "to_peer_id", "to_peer_name", "to_session_id", "to_session_name", "delivery", "state", "reply_text", "error_reason", "hop_count", "created_at", "settled_at")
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
    def __init__(self, message_id: _Optional[str] = ..., request_id: _Optional[str] = ..., from_peer_id: _Optional[str] = ..., from_peer_name: _Optional[str] = ..., from_session_id: _Optional[str] = ..., to_peer_id: _Optional[str] = ..., to_peer_name: _Optional[str] = ..., to_session_id: _Optional[str] = ..., to_session_name: _Optional[str] = ..., delivery: _Optional[str] = ..., state: _Optional[_Union[MeshMessageState, str]] = ..., reply_text: _Optional[str] = ..., error_reason: _Optional[str] = ..., hop_count: _Optional[int] = ..., created_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., settled_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class MeshInboxEntry(_message.Message):
    __slots__ = ("message_id", "action", "state", "from_peer_name", "from_session_id", "text", "reply_text", "error_reason", "created_at", "updated_at")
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
    def __init__(self, message_id: _Optional[str] = ..., action: _Optional[str] = ..., state: _Optional[_Union[MeshMessageState, str]] = ..., from_peer_name: _Optional[str] = ..., from_session_id: _Optional[str] = ..., text: _Optional[str] = ..., reply_text: _Optional[str] = ..., error_reason: _Optional[str] = ..., created_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ListMeshPeersRequest(_message.Message):
    __slots__ = ("org_id", "network_id", "page_size", "page_token")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    page_size: int
    page_token: str
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ..., page_size: _Optional[int] = ..., page_token: _Optional[str] = ...) -> None: ...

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
    __slots__ = ("org_id", "target_peer", "target_session", "text", "request_id", "reply_to", "notify_sender_session", "allow_terminal")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_FIELD_NUMBER: _ClassVar[int]
    TARGET_SESSION_FIELD_NUMBER: _ClassVar[int]
    TEXT_FIELD_NUMBER: _ClassVar[int]
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    REPLY_TO_FIELD_NUMBER: _ClassVar[int]
    NOTIFY_SENDER_SESSION_FIELD_NUMBER: _ClassVar[int]
    ALLOW_TERMINAL_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    target_peer: str
    target_session: str
    text: str
    request_id: str
    reply_to: str
    notify_sender_session: str
    allow_terminal: bool
    def __init__(self, org_id: _Optional[str] = ..., target_peer: _Optional[str] = ..., target_session: _Optional[str] = ..., text: _Optional[str] = ..., request_id: _Optional[str] = ..., reply_to: _Optional[str] = ..., notify_sender_session: _Optional[str] = ..., allow_terminal: _Optional[bool] = ...) -> None: ...

class SendMeshMessageResponse(_message.Message):
    __slots__ = ("message",)
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    message: MeshPeerMessage
    def __init__(self, message: _Optional[_Union[MeshPeerMessage, _Mapping]] = ...) -> None: ...

class GetMeshMessageRequest(_message.Message):
    __slots__ = ("org_id", "message_id", "wait_up_to_seconds")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_ID_FIELD_NUMBER: _ClassVar[int]
    WAIT_UP_TO_SECONDS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    message_id: str
    wait_up_to_seconds: int
    def __init__(self, org_id: _Optional[str] = ..., message_id: _Optional[str] = ..., wait_up_to_seconds: _Optional[int] = ...) -> None: ...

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
    __slots__ = ("org_id", "session_id", "limit")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    LIMIT_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    session_id: str
    limit: int
    def __init__(self, org_id: _Optional[str] = ..., session_id: _Optional[str] = ..., limit: _Optional[int] = ...) -> None: ...

class ReadSelfInboxResponse(_message.Message):
    __slots__ = ("session_id", "session_name", "entries")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_NAME_FIELD_NUMBER: _ClassVar[int]
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    session_name: str
    entries: _containers.RepeatedCompositeFieldContainer[MeshInboxEntry]
    def __init__(self, session_id: _Optional[str] = ..., session_name: _Optional[str] = ..., entries: _Optional[_Iterable[_Union[MeshInboxEntry, _Mapping]]] = ...) -> None: ...

class ExecMeshPeerCommandRequest(_message.Message):
    __slots__ = ("org_id", "target_peer", "command", "working_dir", "timeout_seconds")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    WORKING_DIR_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    target_peer: str
    command: _containers.RepeatedScalarFieldContainer[str]
    working_dir: str
    timeout_seconds: int
    def __init__(self, org_id: _Optional[str] = ..., target_peer: _Optional[str] = ..., command: _Optional[_Iterable[str]] = ..., working_dir: _Optional[str] = ..., timeout_seconds: _Optional[int] = ...) -> None: ...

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
    def __init__(self, exit_code: _Optional[int] = ..., stdout: _Optional[bytes] = ..., stderr: _Optional[bytes] = ..., truncated: _Optional[bool] = ...) -> None: ...

class LaunchMeshPeerSessionRequest(_message.Message):
    __slots__ = ("org_id", "target_peer", "name", "command", "working_dir", "pty")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    COMMAND_FIELD_NUMBER: _ClassVar[int]
    WORKING_DIR_FIELD_NUMBER: _ClassVar[int]
    PTY_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    target_peer: str
    name: str
    command: _containers.RepeatedScalarFieldContainer[str]
    working_dir: str
    pty: bool
    def __init__(self, org_id: _Optional[str] = ..., target_peer: _Optional[str] = ..., name: _Optional[str] = ..., command: _Optional[_Iterable[str]] = ..., working_dir: _Optional[str] = ..., pty: _Optional[bool] = ...) -> None: ...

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
