from codewire.v1 import api_key_pb2 as _api_key_pb2
from codewire.v1 import organization_pb2 as _organization_pb2
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class MeshAuthorizationPrincipalKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MESH_AUTHORIZATION_PRINCIPAL_KIND_UNSPECIFIED: _ClassVar[MeshAuthorizationPrincipalKind]
    MESH_AUTHORIZATION_PRINCIPAL_KIND_USER: _ClassVar[MeshAuthorizationPrincipalKind]

class MeshAuthorizationCredentialKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MESH_AUTHORIZATION_CREDENTIAL_KIND_UNSPECIFIED: _ClassVar[MeshAuthorizationCredentialKind]
    MESH_AUTHORIZATION_CREDENTIAL_KIND_SESSION_COOKIE: _ClassVar[MeshAuthorizationCredentialKind]
    MESH_AUTHORIZATION_CREDENTIAL_KIND_OAUTH_BEARER: _ClassVar[MeshAuthorizationCredentialKind]
    MESH_AUTHORIZATION_CREDENTIAL_KIND_API_KEY: _ClassVar[MeshAuthorizationCredentialKind]

class MeshCarriedCredentialKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MESH_CARRIED_CREDENTIAL_KIND_UNSPECIFIED: _ClassVar[MeshCarriedCredentialKind]
    MESH_CARRIED_CREDENTIAL_KIND_SESSION: _ClassVar[MeshCarriedCredentialKind]
    MESH_CARRIED_CREDENTIAL_KIND_OAUTH_TOKEN: _ClassVar[MeshCarriedCredentialKind]
    MESH_CARRIED_CREDENTIAL_KIND_API_KEY: _ClassVar[MeshCarriedCredentialKind]
    MESH_CARRIED_CREDENTIAL_KIND_USER_TOKEN: _ClassVar[MeshCarriedCredentialKind]
MESH_AUTHORIZATION_PRINCIPAL_KIND_UNSPECIFIED: MeshAuthorizationPrincipalKind
MESH_AUTHORIZATION_PRINCIPAL_KIND_USER: MeshAuthorizationPrincipalKind
MESH_AUTHORIZATION_CREDENTIAL_KIND_UNSPECIFIED: MeshAuthorizationCredentialKind
MESH_AUTHORIZATION_CREDENTIAL_KIND_SESSION_COOKIE: MeshAuthorizationCredentialKind
MESH_AUTHORIZATION_CREDENTIAL_KIND_OAUTH_BEARER: MeshAuthorizationCredentialKind
MESH_AUTHORIZATION_CREDENTIAL_KIND_API_KEY: MeshAuthorizationCredentialKind
MESH_CARRIED_CREDENTIAL_KIND_UNSPECIFIED: MeshCarriedCredentialKind
MESH_CARRIED_CREDENTIAL_KIND_SESSION: MeshCarriedCredentialKind
MESH_CARRIED_CREDENTIAL_KIND_OAUTH_TOKEN: MeshCarriedCredentialKind
MESH_CARRIED_CREDENTIAL_KIND_API_KEY: MeshCarriedCredentialKind
MESH_CARRIED_CREDENTIAL_KIND_USER_TOKEN: MeshCarriedCredentialKind

class ResolveMeshAuthorizationRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ResolveMeshAuthorizationResponse(_message.Message):
    __slots__ = ("context",)
    CONTEXT_FIELD_NUMBER: _ClassVar[int]
    context: MeshAuthorizationContext
    def __init__(self, context: _Optional[_Union[MeshAuthorizationContext, _Mapping]] = ...) -> None: ...

class MeshAuthorizationContext(_message.Message):
    __slots__ = ("principal_id", "principal_kind", "org_id", "role", "credential_kind", "organization_deleting", "api_key_permissions", "carried_admission")
    PRINCIPAL_ID_FIELD_NUMBER: _ClassVar[int]
    PRINCIPAL_KIND_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ROLE_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_KIND_FIELD_NUMBER: _ClassVar[int]
    ORGANIZATION_DELETING_FIELD_NUMBER: _ClassVar[int]
    API_KEY_PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    CARRIED_ADMISSION_FIELD_NUMBER: _ClassVar[int]
    principal_id: str
    principal_kind: MeshAuthorizationPrincipalKind
    org_id: str
    role: _organization_pb2.OrgRole
    credential_kind: MeshAuthorizationCredentialKind
    organization_deleting: bool
    api_key_permissions: _api_key_pb2.ApiKeyPermissionList
    carried_admission: MeshCarriedAdmission
    def __init__(self, principal_id: _Optional[str] = ..., principal_kind: _Optional[_Union[MeshAuthorizationPrincipalKind, str]] = ..., org_id: _Optional[str] = ..., role: _Optional[_Union[_organization_pb2.OrgRole, str]] = ..., credential_kind: _Optional[_Union[MeshAuthorizationCredentialKind, str]] = ..., organization_deleting: _Optional[bool] = ..., api_key_permissions: _Optional[_Union[_api_key_pb2.ApiKeyPermissionList, _Mapping]] = ..., carried_admission: _Optional[_Union[MeshCarriedAdmission, _Mapping]] = ...) -> None: ...

class MeshCarriedAdmission(_message.Message):
    __slots__ = ("user_id", "org_id", "credential_kind", "authority_id", "client_id", "through")
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_KIND_FIELD_NUMBER: _ClassVar[int]
    AUTHORITY_ID_FIELD_NUMBER: _ClassVar[int]
    CLIENT_ID_FIELD_NUMBER: _ClassVar[int]
    THROUGH_FIELD_NUMBER: _ClassVar[int]
    user_id: str
    org_id: str
    credential_kind: MeshCarriedCredentialKind
    authority_id: str
    client_id: str
    through: int
    def __init__(self, user_id: _Optional[str] = ..., org_id: _Optional[str] = ..., credential_kind: _Optional[_Union[MeshCarriedCredentialKind, str]] = ..., authority_id: _Optional[str] = ..., client_id: _Optional[str] = ..., through: _Optional[int] = ...) -> None: ...
