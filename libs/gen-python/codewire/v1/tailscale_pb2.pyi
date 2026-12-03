import datetime

from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class TailscaleProvider(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    TAILSCALE_PROVIDER_UNSPECIFIED: _ClassVar[TailscaleProvider]
    TAILSCALE_PROVIDER_TAILSCALE: _ClassVar[TailscaleProvider]
    TAILSCALE_PROVIDER_HEADSCALE: _ClassVar[TailscaleProvider]

class TailscaleAuthMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    TAILSCALE_AUTH_MODE_UNSPECIFIED: _ClassVar[TailscaleAuthMode]
    TAILSCALE_AUTH_MODE_OIDC_WIF: _ClassVar[TailscaleAuthMode]
    TAILSCALE_AUTH_MODE_INTERACTIVE: _ClassVar[TailscaleAuthMode]

class TailscaleDesiredState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    TAILSCALE_DESIRED_STATE_UNSPECIFIED: _ClassVar[TailscaleDesiredState]
    TAILSCALE_DESIRED_STATE_CONNECTED: _ClassVar[TailscaleDesiredState]
    TAILSCALE_DESIRED_STATE_DISCONNECTED: _ClassVar[TailscaleDesiredState]

class TailscaleRuntimeStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    TAILSCALE_RUNTIME_STATUS_UNSPECIFIED: _ClassVar[TailscaleRuntimeStatus]
    TAILSCALE_RUNTIME_STATUS_DISCONNECTED: _ClassVar[TailscaleRuntimeStatus]
    TAILSCALE_RUNTIME_STATUS_STARTING: _ClassVar[TailscaleRuntimeStatus]
    TAILSCALE_RUNTIME_STATUS_CONNECTED: _ClassVar[TailscaleRuntimeStatus]
    TAILSCALE_RUNTIME_STATUS_NEEDS_LOGIN: _ClassVar[TailscaleRuntimeStatus]
    TAILSCALE_RUNTIME_STATUS_NEEDS_APPROVAL: _ClassVar[TailscaleRuntimeStatus]
    TAILSCALE_RUNTIME_STATUS_ERROR: _ClassVar[TailscaleRuntimeStatus]

class UpdateEnvironmentTailscaleAction(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UPDATE_ENVIRONMENT_TAILSCALE_ACTION_UNSPECIFIED: _ClassVar[UpdateEnvironmentTailscaleAction]
    UPDATE_ENVIRONMENT_TAILSCALE_ACTION_CONNECT_CONNECTION: _ClassVar[UpdateEnvironmentTailscaleAction]
    UPDATE_ENVIRONMENT_TAILSCALE_ACTION_START_INTERACTIVE: _ClassVar[UpdateEnvironmentTailscaleAction]
    UPDATE_ENVIRONMENT_TAILSCALE_ACTION_REAUTHENTICATE: _ClassVar[UpdateEnvironmentTailscaleAction]
    UPDATE_ENVIRONMENT_TAILSCALE_ACTION_DISCONNECT: _ClassVar[UpdateEnvironmentTailscaleAction]
TAILSCALE_PROVIDER_UNSPECIFIED: TailscaleProvider
TAILSCALE_PROVIDER_TAILSCALE: TailscaleProvider
TAILSCALE_PROVIDER_HEADSCALE: TailscaleProvider
TAILSCALE_AUTH_MODE_UNSPECIFIED: TailscaleAuthMode
TAILSCALE_AUTH_MODE_OIDC_WIF: TailscaleAuthMode
TAILSCALE_AUTH_MODE_INTERACTIVE: TailscaleAuthMode
TAILSCALE_DESIRED_STATE_UNSPECIFIED: TailscaleDesiredState
TAILSCALE_DESIRED_STATE_CONNECTED: TailscaleDesiredState
TAILSCALE_DESIRED_STATE_DISCONNECTED: TailscaleDesiredState
TAILSCALE_RUNTIME_STATUS_UNSPECIFIED: TailscaleRuntimeStatus
TAILSCALE_RUNTIME_STATUS_DISCONNECTED: TailscaleRuntimeStatus
TAILSCALE_RUNTIME_STATUS_STARTING: TailscaleRuntimeStatus
TAILSCALE_RUNTIME_STATUS_CONNECTED: TailscaleRuntimeStatus
TAILSCALE_RUNTIME_STATUS_NEEDS_LOGIN: TailscaleRuntimeStatus
TAILSCALE_RUNTIME_STATUS_NEEDS_APPROVAL: TailscaleRuntimeStatus
TAILSCALE_RUNTIME_STATUS_ERROR: TailscaleRuntimeStatus
UPDATE_ENVIRONMENT_TAILSCALE_ACTION_UNSPECIFIED: UpdateEnvironmentTailscaleAction
UPDATE_ENVIRONMENT_TAILSCALE_ACTION_CONNECT_CONNECTION: UpdateEnvironmentTailscaleAction
UPDATE_ENVIRONMENT_TAILSCALE_ACTION_START_INTERACTIVE: UpdateEnvironmentTailscaleAction
UPDATE_ENVIRONMENT_TAILSCALE_ACTION_REAUTHENTICATE: UpdateEnvironmentTailscaleAction
UPDATE_ENVIRONMENT_TAILSCALE_ACTION_DISCONNECT: UpdateEnvironmentTailscaleAction

class TailscaleConnection(_message.Message):
    __slots__ = ("id", "org_id", "name", "provider", "control_url", "auth_mode", "client_id", "audience", "tag", "required_group", "accept_routes", "environments_using", "created_at", "created_by")
    ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    CONTROL_URL_FIELD_NUMBER: _ClassVar[int]
    AUTH_MODE_FIELD_NUMBER: _ClassVar[int]
    CLIENT_ID_FIELD_NUMBER: _ClassVar[int]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_GROUP_FIELD_NUMBER: _ClassVar[int]
    ACCEPT_ROUTES_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENTS_USING_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    CREATED_BY_FIELD_NUMBER: _ClassVar[int]
    id: str
    org_id: str
    name: str
    provider: TailscaleProvider
    control_url: str
    auth_mode: TailscaleAuthMode
    client_id: str
    audience: str
    tag: str
    required_group: str
    accept_routes: bool
    environments_using: int
    created_at: _timestamp_pb2.Timestamp
    created_by: str
    def __init__(self, id: _Optional[str] = ..., org_id: _Optional[str] = ..., name: _Optional[str] = ..., provider: _Optional[_Union[TailscaleProvider, str]] = ..., control_url: _Optional[str] = ..., auth_mode: _Optional[_Union[TailscaleAuthMode, str]] = ..., client_id: _Optional[str] = ..., audience: _Optional[str] = ..., tag: _Optional[str] = ..., required_group: _Optional[str] = ..., accept_routes: _Optional[bool] = ..., environments_using: _Optional[int] = ..., created_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., created_by: _Optional[str] = ...) -> None: ...

class CreateTailscaleConnectionRequest(_message.Message):
    __slots__ = ("org_id", "name", "provider", "control_url", "auth_mode", "client_id", "audience", "tag", "required_group", "accept_routes")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    CONTROL_URL_FIELD_NUMBER: _ClassVar[int]
    AUTH_MODE_FIELD_NUMBER: _ClassVar[int]
    CLIENT_ID_FIELD_NUMBER: _ClassVar[int]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_GROUP_FIELD_NUMBER: _ClassVar[int]
    ACCEPT_ROUTES_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    name: str
    provider: TailscaleProvider
    control_url: str
    auth_mode: TailscaleAuthMode
    client_id: str
    audience: str
    tag: str
    required_group: str
    accept_routes: bool
    def __init__(self, org_id: _Optional[str] = ..., name: _Optional[str] = ..., provider: _Optional[_Union[TailscaleProvider, str]] = ..., control_url: _Optional[str] = ..., auth_mode: _Optional[_Union[TailscaleAuthMode, str]] = ..., client_id: _Optional[str] = ..., audience: _Optional[str] = ..., tag: _Optional[str] = ..., required_group: _Optional[str] = ..., accept_routes: _Optional[bool] = ...) -> None: ...

class CreateTailscaleConnectionResponse(_message.Message):
    __slots__ = ("connection",)
    CONNECTION_FIELD_NUMBER: _ClassVar[int]
    connection: TailscaleConnection
    def __init__(self, connection: _Optional[_Union[TailscaleConnection, _Mapping]] = ...) -> None: ...

class ListTailscaleConnectionsRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ListTailscaleConnectionsResponse(_message.Message):
    __slots__ = ("connections", "oidc_issuer_url", "oidc_subject_pattern", "sandbox_identity_enabled")
    CONNECTIONS_FIELD_NUMBER: _ClassVar[int]
    OIDC_ISSUER_URL_FIELD_NUMBER: _ClassVar[int]
    OIDC_SUBJECT_PATTERN_FIELD_NUMBER: _ClassVar[int]
    SANDBOX_IDENTITY_ENABLED_FIELD_NUMBER: _ClassVar[int]
    connections: _containers.RepeatedCompositeFieldContainer[TailscaleConnection]
    oidc_issuer_url: str
    oidc_subject_pattern: str
    sandbox_identity_enabled: bool
    def __init__(self, connections: _Optional[_Iterable[_Union[TailscaleConnection, _Mapping]]] = ..., oidc_issuer_url: _Optional[str] = ..., oidc_subject_pattern: _Optional[str] = ..., sandbox_identity_enabled: _Optional[bool] = ...) -> None: ...

class DeleteTailscaleConnectionRequest(_message.Message):
    __slots__ = ("org_id", "connection_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    CONNECTION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    connection_id: str
    def __init__(self, org_id: _Optional[str] = ..., connection_id: _Optional[str] = ...) -> None: ...

class DeleteTailscaleConnectionResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class CreateEnvironmentTailscaleSelection(_message.Message):
    __slots__ = ("connection_id", "interactive", "control_url", "accept_routes")
    CONNECTION_ID_FIELD_NUMBER: _ClassVar[int]
    INTERACTIVE_FIELD_NUMBER: _ClassVar[int]
    CONTROL_URL_FIELD_NUMBER: _ClassVar[int]
    ACCEPT_ROUTES_FIELD_NUMBER: _ClassVar[int]
    connection_id: str
    interactive: bool
    control_url: str
    accept_routes: bool
    def __init__(self, connection_id: _Optional[str] = ..., interactive: _Optional[bool] = ..., control_url: _Optional[str] = ..., accept_routes: _Optional[bool] = ...) -> None: ...

class EnvironmentTailscaleStatus(_message.Message):
    __slots__ = ("enabled", "connection_id", "connection_name", "provider", "control_url", "auth_mode", "client_id", "tag", "accept_routes", "desired_state", "status", "tailnet_name", "tailscale_ip", "magic_dns", "auth_url", "transport", "error_code", "error_message", "updated_at")
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    CONNECTION_ID_FIELD_NUMBER: _ClassVar[int]
    CONNECTION_NAME_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    CONTROL_URL_FIELD_NUMBER: _ClassVar[int]
    AUTH_MODE_FIELD_NUMBER: _ClassVar[int]
    CLIENT_ID_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    ACCEPT_ROUTES_FIELD_NUMBER: _ClassVar[int]
    DESIRED_STATE_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    TAILNET_NAME_FIELD_NUMBER: _ClassVar[int]
    TAILSCALE_IP_FIELD_NUMBER: _ClassVar[int]
    MAGIC_DNS_FIELD_NUMBER: _ClassVar[int]
    AUTH_URL_FIELD_NUMBER: _ClassVar[int]
    TRANSPORT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    enabled: bool
    connection_id: str
    connection_name: str
    provider: TailscaleProvider
    control_url: str
    auth_mode: TailscaleAuthMode
    client_id: str
    tag: str
    accept_routes: bool
    desired_state: TailscaleDesiredState
    status: TailscaleRuntimeStatus
    tailnet_name: str
    tailscale_ip: str
    magic_dns: str
    auth_url: str
    transport: str
    error_code: str
    error_message: str
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, enabled: _Optional[bool] = ..., connection_id: _Optional[str] = ..., connection_name: _Optional[str] = ..., provider: _Optional[_Union[TailscaleProvider, str]] = ..., control_url: _Optional[str] = ..., auth_mode: _Optional[_Union[TailscaleAuthMode, str]] = ..., client_id: _Optional[str] = ..., tag: _Optional[str] = ..., accept_routes: _Optional[bool] = ..., desired_state: _Optional[_Union[TailscaleDesiredState, str]] = ..., status: _Optional[_Union[TailscaleRuntimeStatus, str]] = ..., tailnet_name: _Optional[str] = ..., tailscale_ip: _Optional[str] = ..., magic_dns: _Optional[str] = ..., auth_url: _Optional[str] = ..., transport: _Optional[str] = ..., error_code: _Optional[str] = ..., error_message: _Optional[str] = ..., updated_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class UpdateEnvironmentTailscaleRequest(_message.Message):
    __slots__ = ("org_id", "environment_id", "action", "connection_id", "control_url", "accept_routes")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    CONNECTION_ID_FIELD_NUMBER: _ClassVar[int]
    CONTROL_URL_FIELD_NUMBER: _ClassVar[int]
    ACCEPT_ROUTES_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    action: UpdateEnvironmentTailscaleAction
    connection_id: str
    control_url: str
    accept_routes: bool
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ..., action: _Optional[_Union[UpdateEnvironmentTailscaleAction, str]] = ..., connection_id: _Optional[str] = ..., control_url: _Optional[str] = ..., accept_routes: _Optional[bool] = ...) -> None: ...

class UpdateEnvironmentTailscaleResponse(_message.Message):
    __slots__ = ("tailscale",)
    TAILSCALE_FIELD_NUMBER: _ClassVar[int]
    tailscale: EnvironmentTailscaleStatus
    def __init__(self, tailscale: _Optional[_Union[EnvironmentTailscaleStatus, _Mapping]] = ...) -> None: ...
