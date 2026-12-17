from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class MeshRexConfig(_message.Message):
    __slots__ = ("org_id", "network_id", "enabled", "tailscale_connection_id", "tailnet_hostname", "allow_tailnet_members", "default_preset_id", "default_credential_profile_id", "default_visibility", "updated_by_user_id", "created_at", "updated_at")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    TAILSCALE_CONNECTION_ID_FIELD_NUMBER: _ClassVar[int]
    TAILNET_HOSTNAME_FIELD_NUMBER: _ClassVar[int]
    ALLOW_TAILNET_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_PRESET_ID_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_CREDENTIAL_PROFILE_ID_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_VISIBILITY_FIELD_NUMBER: _ClassVar[int]
    UPDATED_BY_USER_ID_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    enabled: bool
    tailscale_connection_id: str
    tailnet_hostname: str
    allow_tailnet_members: bool
    default_preset_id: str
    default_credential_profile_id: str
    default_visibility: str
    updated_by_user_id: str
    created_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ..., enabled: bool = ..., tailscale_connection_id: _Optional[str] = ..., tailnet_hostname: _Optional[str] = ..., allow_tailnet_members: bool = ..., default_preset_id: _Optional[str] = ..., default_credential_profile_id: _Optional[str] = ..., default_visibility: _Optional[str] = ..., updated_by_user_id: _Optional[str] = ..., created_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[_timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class GetMeshRexConfigRequest(_message.Message):
    __slots__ = ("org_id", "network_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ...) -> None: ...

class GetMeshRexConfigResponse(_message.Message):
    __slots__ = ("config",)
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    config: MeshRexConfig
    def __init__(self, config: _Optional[_Union[MeshRexConfig, _Mapping]] = ...) -> None: ...

class ListMeshRexConfigsRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ListMeshRexConfigsResponse(_message.Message):
    __slots__ = ("configs",)
    CONFIGS_FIELD_NUMBER: _ClassVar[int]
    configs: _containers.RepeatedCompositeFieldContainer[MeshRexConfig]
    def __init__(self, configs: _Optional[_Iterable[_Union[MeshRexConfig, _Mapping]]] = ...) -> None: ...

class UpdateMeshRexConfigRequest(_message.Message):
    __slots__ = ("org_id", "network_id", "enabled", "tailscale_connection_id", "tailnet_hostname", "allow_tailnet_members", "default_preset_id", "default_credential_profile_id", "default_visibility")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    TAILSCALE_CONNECTION_ID_FIELD_NUMBER: _ClassVar[int]
    TAILNET_HOSTNAME_FIELD_NUMBER: _ClassVar[int]
    ALLOW_TAILNET_MEMBERS_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_PRESET_ID_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_CREDENTIAL_PROFILE_ID_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_VISIBILITY_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    network_id: str
    enabled: bool
    tailscale_connection_id: str
    tailnet_hostname: str
    allow_tailnet_members: bool
    default_preset_id: str
    default_credential_profile_id: str
    default_visibility: str
    def __init__(self, org_id: _Optional[str] = ..., network_id: _Optional[str] = ..., enabled: bool = ..., tailscale_connection_id: _Optional[str] = ..., tailnet_hostname: _Optional[str] = ..., allow_tailnet_members: bool = ..., default_preset_id: _Optional[str] = ..., default_credential_profile_id: _Optional[str] = ..., default_visibility: _Optional[str] = ...) -> None: ...

class UpdateMeshRexConfigResponse(_message.Message):
    __slots__ = ("config",)
    CONFIG_FIELD_NUMBER: _ClassVar[int]
    config: MeshRexConfig
    def __init__(self, config: _Optional[_Union[MeshRexConfig, _Mapping]] = ...) -> None: ...
