import datetime

from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class EnvironmentBrowserState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ENVIRONMENT_BROWSER_STATE_UNSPECIFIED: _ClassVar[EnvironmentBrowserState]
    ENVIRONMENT_BROWSER_STATE_UNAVAILABLE: _ClassVar[EnvironmentBrowserState]
    ENVIRONMENT_BROWSER_STATE_STOPPED: _ClassVar[EnvironmentBrowserState]
    ENVIRONMENT_BROWSER_STATE_STARTING: _ClassVar[EnvironmentBrowserState]
    ENVIRONMENT_BROWSER_STATE_RUNNING: _ClassVar[EnvironmentBrowserState]

class BrowserSessionStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    BROWSER_SESSION_STATUS_UNSPECIFIED: _ClassVar[BrowserSessionStatus]
    BROWSER_SESSION_STATUS_CREATED: _ClassVar[BrowserSessionStatus]
    BROWSER_SESSION_STATUS_RUNNING: _ClassVar[BrowserSessionStatus]
    BROWSER_SESSION_STATUS_COMPLETED: _ClassVar[BrowserSessionStatus]
    BROWSER_SESSION_STATUS_FAILED: _ClassVar[BrowserSessionStatus]
    BROWSER_SESSION_STATUS_TIMED_OUT: _ClassVar[BrowserSessionStatus]
ENVIRONMENT_BROWSER_STATE_UNSPECIFIED: EnvironmentBrowserState
ENVIRONMENT_BROWSER_STATE_UNAVAILABLE: EnvironmentBrowserState
ENVIRONMENT_BROWSER_STATE_STOPPED: EnvironmentBrowserState
ENVIRONMENT_BROWSER_STATE_STARTING: EnvironmentBrowserState
ENVIRONMENT_BROWSER_STATE_RUNNING: EnvironmentBrowserState
BROWSER_SESSION_STATUS_UNSPECIFIED: BrowserSessionStatus
BROWSER_SESSION_STATUS_CREATED: BrowserSessionStatus
BROWSER_SESSION_STATUS_RUNNING: BrowserSessionStatus
BROWSER_SESSION_STATUS_COMPLETED: BrowserSessionStatus
BROWSER_SESSION_STATUS_FAILED: BrowserSessionStatus
BROWSER_SESSION_STATUS_TIMED_OUT: BrowserSessionStatus

class EnvironmentBrowser(_message.Message):
    __slots__ = ("state", "unavailable_reason", "running")
    STATE_FIELD_NUMBER: _ClassVar[int]
    UNAVAILABLE_REASON_FIELD_NUMBER: _ClassVar[int]
    RUNNING_FIELD_NUMBER: _ClassVar[int]
    state: EnvironmentBrowserState
    unavailable_reason: str
    running: EnvironmentBrowserRunning
    def __init__(self, state: _Optional[_Union[EnvironmentBrowserState, str]] = ..., unavailable_reason: _Optional[str] = ..., running: _Optional[_Union[EnvironmentBrowserRunning, _Mapping]] = ...) -> None: ...

class EnvironmentBrowserRunning(_message.Message):
    __slots__ = ("port", "headless", "viewport_width", "viewport_height", "started_at")
    PORT_FIELD_NUMBER: _ClassVar[int]
    HEADLESS_FIELD_NUMBER: _ClassVar[int]
    VIEWPORT_WIDTH_FIELD_NUMBER: _ClassVar[int]
    VIEWPORT_HEIGHT_FIELD_NUMBER: _ClassVar[int]
    STARTED_AT_FIELD_NUMBER: _ClassVar[int]
    port: int
    headless: bool
    viewport_width: int
    viewport_height: int
    started_at: _timestamp_pb2.Timestamp
    def __init__(self, port: _Optional[int] = ..., headless: _Optional[bool] = ..., viewport_width: _Optional[int] = ..., viewport_height: _Optional[int] = ..., started_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class StartBrowserRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "headless", "viewport_width", "viewport_height", "proxy_server")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    HEADLESS_FIELD_NUMBER: _ClassVar[int]
    VIEWPORT_WIDTH_FIELD_NUMBER: _ClassVar[int]
    VIEWPORT_HEIGHT_FIELD_NUMBER: _ClassVar[int]
    PROXY_SERVER_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    headless: bool
    viewport_width: int
    viewport_height: int
    proxy_server: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., headless: _Optional[bool] = ..., viewport_width: _Optional[int] = ..., viewport_height: _Optional[int] = ..., proxy_server: _Optional[str] = ...) -> None: ...

class StartBrowserResponse(_message.Message):
    __slots__ = ("browser", "connect_url", "connect_url_expires_at")
    BROWSER_FIELD_NUMBER: _ClassVar[int]
    CONNECT_URL_FIELD_NUMBER: _ClassVar[int]
    CONNECT_URL_EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    browser: EnvironmentBrowser
    connect_url: str
    connect_url_expires_at: _timestamp_pb2.Timestamp
    def __init__(self, browser: _Optional[_Union[EnvironmentBrowser, _Mapping]] = ..., connect_url: _Optional[str] = ..., connect_url_expires_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetBrowserRequest(_message.Message):
    __slots__ = ("org_id", "environment_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ...) -> None: ...

class GetBrowserResponse(_message.Message):
    __slots__ = ("browser",)
    BROWSER_FIELD_NUMBER: _ClassVar[int]
    browser: EnvironmentBrowser
    def __init__(self, browser: _Optional[_Union[EnvironmentBrowser, _Mapping]] = ...) -> None: ...

class MintBrowserConnectUrlRequest(_message.Message):
    __slots__ = ("org_id", "environment_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ...) -> None: ...

class MintBrowserConnectUrlResponse(_message.Message):
    __slots__ = ("connect_url", "expires_at")
    CONNECT_URL_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    connect_url: str
    expires_at: _timestamp_pb2.Timestamp
    def __init__(self, connect_url: _Optional[str] = ..., expires_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class StopBrowserRequest(_message.Message):
    __slots__ = ("org_id", "environment_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ...) -> None: ...

class StopBrowserResponse(_message.Message):
    __slots__ = ("browser",)
    BROWSER_FIELD_NUMBER: _ClassVar[int]
    browser: EnvironmentBrowser
    def __init__(self, browser: _Optional[_Union[EnvironmentBrowser, _Mapping]] = ...) -> None: ...

class BrowserSession(_message.Message):
    __slots__ = ("session_id", "org_id", "status", "headless", "viewport_width", "viewport_height", "created_at", "expires_at", "ended_at", "labels")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    HEADLESS_FIELD_NUMBER: _ClassVar[int]
    VIEWPORT_WIDTH_FIELD_NUMBER: _ClassVar[int]
    VIEWPORT_HEIGHT_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    ENDED_AT_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    org_id: str
    status: BrowserSessionStatus
    headless: bool
    viewport_width: int
    viewport_height: int
    created_at: _timestamp_pb2.Timestamp
    expires_at: _timestamp_pb2.Timestamp
    ended_at: _timestamp_pb2.Timestamp
    labels: _containers.ScalarMap[str, str]
    def __init__(self, session_id: _Optional[str] = ..., org_id: _Optional[str] = ..., status: _Optional[_Union[BrowserSessionStatus, str]] = ..., headless: _Optional[bool] = ..., viewport_width: _Optional[int] = ..., viewport_height: _Optional[int] = ..., created_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., expires_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., ended_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., labels: _Optional[_Mapping[str, str]] = ...) -> None: ...

class CreateBrowserSessionRequest(_message.Message):
    __slots__ = ("org_id", "headless", "viewport_width", "viewport_height", "timeout_seconds", "proxy_server", "labels", "idempotency_key")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    HEADLESS_FIELD_NUMBER: _ClassVar[int]
    VIEWPORT_WIDTH_FIELD_NUMBER: _ClassVar[int]
    VIEWPORT_HEIGHT_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    PROXY_SERVER_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    IDEMPOTENCY_KEY_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    headless: bool
    viewport_width: int
    viewport_height: int
    timeout_seconds: int
    proxy_server: str
    labels: _containers.ScalarMap[str, str]
    idempotency_key: str
    def __init__(self, org_id: _Optional[str] = ..., headless: _Optional[bool] = ..., viewport_width: _Optional[int] = ..., viewport_height: _Optional[int] = ..., timeout_seconds: _Optional[int] = ..., proxy_server: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., idempotency_key: _Optional[str] = ...) -> None: ...

class CreateBrowserSessionResponse(_message.Message):
    __slots__ = ("session", "connect_url", "connect_url_expires_at")
    SESSION_FIELD_NUMBER: _ClassVar[int]
    CONNECT_URL_FIELD_NUMBER: _ClassVar[int]
    CONNECT_URL_EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    session: BrowserSession
    connect_url: str
    connect_url_expires_at: _timestamp_pb2.Timestamp
    def __init__(self, session: _Optional[_Union[BrowserSession, _Mapping]] = ..., connect_url: _Optional[str] = ..., connect_url_expires_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetBrowserSessionRequest(_message.Message):
    __slots__ = ("org_id", "session_id", "include_connect_url")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    INCLUDE_CONNECT_URL_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    session_id: str
    include_connect_url: bool
    def __init__(self, org_id: _Optional[str] = ..., session_id: _Optional[str] = ..., include_connect_url: _Optional[bool] = ...) -> None: ...

class GetBrowserSessionResponse(_message.Message):
    __slots__ = ("session", "connect_url", "connect_url_expires_at")
    SESSION_FIELD_NUMBER: _ClassVar[int]
    CONNECT_URL_FIELD_NUMBER: _ClassVar[int]
    CONNECT_URL_EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    session: BrowserSession
    connect_url: str
    connect_url_expires_at: _timestamp_pb2.Timestamp
    def __init__(self, session: _Optional[_Union[BrowserSession, _Mapping]] = ..., connect_url: _Optional[str] = ..., connect_url_expires_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ListBrowserSessionsRequest(_message.Message):
    __slots__ = ("org_id", "include_ended")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    INCLUDE_ENDED_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    include_ended: bool
    def __init__(self, org_id: _Optional[str] = ..., include_ended: _Optional[bool] = ...) -> None: ...

class ListBrowserSessionsResponse(_message.Message):
    __slots__ = ("sessions",)
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    sessions: _containers.RepeatedCompositeFieldContainer[BrowserSession]
    def __init__(self, sessions: _Optional[_Iterable[_Union[BrowserSession, _Mapping]]] = ...) -> None: ...

class DestroyBrowserSessionRequest(_message.Message):
    __slots__ = ("org_id", "session_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    session_id: str
    def __init__(self, org_id: _Optional[str] = ..., session_id: _Optional[str] = ...) -> None: ...

class DestroyBrowserSessionResponse(_message.Message):
    __slots__ = ("session",)
    SESSION_FIELD_NUMBER: _ClassVar[int]
    session: BrowserSession
    def __init__(self, session: _Optional[_Union[BrowserSession, _Mapping]] = ...) -> None: ...

class GetBrowserSessionConnectUrlRequest(_message.Message):
    __slots__ = ("org_id", "session_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    session_id: str
    def __init__(self, org_id: _Optional[str] = ..., session_id: _Optional[str] = ...) -> None: ...

class GetBrowserSessionConnectUrlResponse(_message.Message):
    __slots__ = ("connect_url", "expires_at")
    CONNECT_URL_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    connect_url: str
    expires_at: _timestamp_pb2.Timestamp
    def __init__(self, connect_url: _Optional[str] = ..., expires_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...
