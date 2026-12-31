from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CoordinatorAccessSurface(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    COORDINATOR_ACCESS_SURFACE_UNSPECIFIED: _ClassVar[CoordinatorAccessSurface]
    COORDINATOR_ACCESS_SURFACE_TERMINAL: _ClassVar[CoordinatorAccessSurface]
    COORDINATOR_ACCESS_SURFACE_SSH: _ClassVar[CoordinatorAccessSurface]
    COORDINATOR_ACCESS_SURFACE_EXEC: _ClassVar[CoordinatorAccessSurface]

class CoordinatorAccessRole(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    COORDINATOR_ACCESS_ROLE_UNSPECIFIED: _ClassVar[CoordinatorAccessRole]
    COORDINATOR_ACCESS_ROLE_OWNER: _ClassVar[CoordinatorAccessRole]
    COORDINATOR_ACCESS_ROLE_ADMIN: _ClassVar[CoordinatorAccessRole]
    COORDINATOR_ACCESS_ROLE_MEMBER: _ClassVar[CoordinatorAccessRole]
    COORDINATOR_ACCESS_ROLE_STAFF: _ClassVar[CoordinatorAccessRole]
COORDINATOR_ACCESS_SURFACE_UNSPECIFIED: CoordinatorAccessSurface
COORDINATOR_ACCESS_SURFACE_TERMINAL: CoordinatorAccessSurface
COORDINATOR_ACCESS_SURFACE_SSH: CoordinatorAccessSurface
COORDINATOR_ACCESS_SURFACE_EXEC: CoordinatorAccessSurface
COORDINATOR_ACCESS_ROLE_UNSPECIFIED: CoordinatorAccessRole
COORDINATOR_ACCESS_ROLE_OWNER: CoordinatorAccessRole
COORDINATOR_ACCESS_ROLE_ADMIN: CoordinatorAccessRole
COORDINATOR_ACCESS_ROLE_MEMBER: CoordinatorAccessRole
COORDINATOR_ACCESS_ROLE_STAFF: CoordinatorAccessRole

class ReportCredentialUsesRequest(_message.Message):
    __slots__ = ("pod_uid", "uses")
    POD_UID_FIELD_NUMBER: _ClassVar[int]
    USES_FIELD_NUMBER: _ClassVar[int]
    pod_uid: str
    uses: _containers.RepeatedCompositeFieldContainer[CredentialUse]
    def __init__(self, pod_uid: _Optional[str] = ..., uses: _Optional[_Iterable[_Union[CredentialUse, _Mapping]]] = ...) -> None: ...

class CredentialUse(_message.Message):
    __slots__ = ("credential_id", "provider", "host", "host_withheld", "first_unix_ms", "last_unix_ms", "count")
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    HOST_FIELD_NUMBER: _ClassVar[int]
    HOST_WITHHELD_FIELD_NUMBER: _ClassVar[int]
    FIRST_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    LAST_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    COUNT_FIELD_NUMBER: _ClassVar[int]
    credential_id: str
    provider: str
    host: str
    host_withheld: bool
    first_unix_ms: int
    last_unix_ms: int
    count: int
    def __init__(self, credential_id: _Optional[str] = ..., provider: _Optional[str] = ..., host: _Optional[str] = ..., host_withheld: bool = ..., first_unix_ms: _Optional[int] = ..., last_unix_ms: _Optional[int] = ..., count: _Optional[int] = ...) -> None: ...

class ReportCredentialUsesResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class CoordinatorAccessUser(_message.Message):
    __slots__ = ("user_id", "role")
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    user_id: str
    role: CoordinatorAccessRole
    def __init__(self, user_id: _Optional[str] = ..., role: _Optional[_Union[CoordinatorAccessRole, str]] = ...) -> None: ...

class ReportCoordinatorAccessOpenedRequest(_message.Message):
    __slots__ = ("environment_id", "surface", "user", "api_key_id", "client_ip", "opened_unix_ms", "session_key")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    SURFACE_FIELD_NUMBER: _ClassVar[int]
    USER_FIELD_NUMBER: _ClassVar[int]
    API_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    CLIENT_IP_FIELD_NUMBER: _ClassVar[int]
    OPENED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    SESSION_KEY_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    surface: CoordinatorAccessSurface
    user: CoordinatorAccessUser
    api_key_id: str
    client_ip: str
    opened_unix_ms: int
    session_key: str
    def __init__(self, environment_id: _Optional[str] = ..., surface: _Optional[_Union[CoordinatorAccessSurface, str]] = ..., user: _Optional[_Union[CoordinatorAccessUser, _Mapping]] = ..., api_key_id: _Optional[str] = ..., client_ip: _Optional[str] = ..., opened_unix_ms: _Optional[int] = ..., session_key: _Optional[str] = ...) -> None: ...

class ReportCoordinatorAccessOpenedResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ReportCoordinatorAccessClosedRequest(_message.Message):
    __slots__ = ("environment_id", "session_key", "closed_unix_ms")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_KEY_FIELD_NUMBER: _ClassVar[int]
    CLOSED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    session_key: str
    closed_unix_ms: int
    def __init__(self, environment_id: _Optional[str] = ..., session_key: _Optional[str] = ..., closed_unix_ms: _Optional[int] = ...) -> None: ...

class ReportCoordinatorAccessClosedResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class MintCredentialIdentityTokenRequest(_message.Message):
    __slots__ = ("org_id", "credential_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    credential_id: str
    def __init__(self, org_id: _Optional[str] = ..., credential_id: _Optional[str] = ...) -> None: ...

class MintCredentialIdentityTokenResponse(_message.Message):
    __slots__ = ("token", "expires_at_unix")
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    token: str
    expires_at_unix: int
    def __init__(self, token: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...
