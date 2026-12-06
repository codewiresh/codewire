from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CredentialRevocationKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CREDENTIAL_REVOCATION_KIND_UNSPECIFIED: _ClassVar[CredentialRevocationKind]
    CREDENTIAL_REVOCATION_KIND_USER: _ClassVar[CredentialRevocationKind]
    CREDENTIAL_REVOCATION_KIND_SESSION: _ClassVar[CredentialRevocationKind]
    CREDENTIAL_REVOCATION_KIND_OAUTH_TOKEN: _ClassVar[CredentialRevocationKind]
    CREDENTIAL_REVOCATION_KIND_OAUTH_GRANT: _ClassVar[CredentialRevocationKind]
    CREDENTIAL_REVOCATION_KIND_API_KEY: _ClassVar[CredentialRevocationKind]
    CREDENTIAL_REVOCATION_KIND_USER_TOKEN: _ClassVar[CredentialRevocationKind]
    CREDENTIAL_REVOCATION_KIND_MEMBERSHIP: _ClassVar[CredentialRevocationKind]
    CREDENTIAL_REVOCATION_KIND_ORGANIZATION: _ClassVar[CredentialRevocationKind]
CREDENTIAL_REVOCATION_KIND_UNSPECIFIED: CredentialRevocationKind
CREDENTIAL_REVOCATION_KIND_USER: CredentialRevocationKind
CREDENTIAL_REVOCATION_KIND_SESSION: CredentialRevocationKind
CREDENTIAL_REVOCATION_KIND_OAUTH_TOKEN: CredentialRevocationKind
CREDENTIAL_REVOCATION_KIND_OAUTH_GRANT: CredentialRevocationKind
CREDENTIAL_REVOCATION_KIND_API_KEY: CredentialRevocationKind
CREDENTIAL_REVOCATION_KIND_USER_TOKEN: CredentialRevocationKind
CREDENTIAL_REVOCATION_KIND_MEMBERSHIP: CredentialRevocationKind
CREDENTIAL_REVOCATION_KIND_ORGANIZATION: CredentialRevocationKind

class WatchCredentialRevocationsRequest(_message.Message):
    __slots__ = ("after_seq",)
    AFTER_SEQ_FIELD_NUMBER: _ClassVar[int]
    after_seq: int
    def __init__(self, after_seq: _Optional[int] = ...) -> None: ...

class CredentialRevocationRow(_message.Message):
    __slots__ = ("seq", "kind", "authority_id", "user_id", "org_id")
    SEQ_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    AUTHORITY_ID_FIELD_NUMBER: _ClassVar[int]
    USER_ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    seq: int
    kind: CredentialRevocationKind
    authority_id: str
    user_id: str
    org_id: str
    def __init__(self, seq: _Optional[int] = ..., kind: _Optional[_Union[CredentialRevocationKind, str]] = ..., authority_id: _Optional[str] = ..., user_id: _Optional[str] = ..., org_id: _Optional[str] = ...) -> None: ...

class RevocationLogSync(_message.Message):
    __slots__ = ("oldest_seq", "newest_seq", "through", "retention_gap")
    OLDEST_SEQ_FIELD_NUMBER: _ClassVar[int]
    NEWEST_SEQ_FIELD_NUMBER: _ClassVar[int]
    THROUGH_FIELD_NUMBER: _ClassVar[int]
    RETENTION_GAP_FIELD_NUMBER: _ClassVar[int]
    oldest_seq: int
    newest_seq: int
    through: int
    retention_gap: bool
    def __init__(self, oldest_seq: _Optional[int] = ..., newest_seq: _Optional[int] = ..., through: _Optional[int] = ..., retention_gap: _Optional[bool] = ...) -> None: ...

class WatchCredentialRevocationsResponse(_message.Message):
    __slots__ = ("sync", "row")
    SYNC_FIELD_NUMBER: _ClassVar[int]
    ROW_FIELD_NUMBER: _ClassVar[int]
    sync: RevocationLogSync
    row: CredentialRevocationRow
    def __init__(self, sync: _Optional[_Union[RevocationLogSync, _Mapping]] = ..., row: _Optional[_Union[CredentialRevocationRow, _Mapping]] = ...) -> None: ...
