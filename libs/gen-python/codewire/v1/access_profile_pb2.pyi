import datetime

from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class AccessProfileEntry(_message.Message):
    __slots__ = ("capability_slot", "credential_id")
    CAPABILITY_SLOT_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    capability_slot: str
    credential_id: str
    def __init__(self, capability_slot: _Optional[str] = ..., credential_id: _Optional[str] = ...) -> None: ...

class AccessProfile(_message.Message):
    __slots__ = ("id", "name", "revision", "entries", "is_default")
    ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    REVISION_FIELD_NUMBER: _ClassVar[int]
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    IS_DEFAULT_FIELD_NUMBER: _ClassVar[int]
    id: str
    name: str
    revision: int
    entries: _containers.RepeatedCompositeFieldContainer[AccessProfileEntry]
    is_default: bool
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., revision: _Optional[int] = ..., entries: _Optional[_Iterable[_Union[AccessProfileEntry, _Mapping]]] = ..., is_default: _Optional[bool] = ...) -> None: ...

class ListAccessProfilesRequest(_message.Message):
    __slots__ = ("page_size", "page_token")
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    page_size: int
    page_token: str
    def __init__(self, page_size: _Optional[int] = ..., page_token: _Optional[str] = ...) -> None: ...

class ListAccessProfilesResponse(_message.Message):
    __slots__ = ("access_profiles", "next_page_token")
    ACCESS_PROFILES_FIELD_NUMBER: _ClassVar[int]
    NEXT_PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    access_profiles: _containers.RepeatedCompositeFieldContainer[AccessProfile]
    next_page_token: str
    def __init__(self, access_profiles: _Optional[_Iterable[_Union[AccessProfile, _Mapping]]] = ..., next_page_token: _Optional[str] = ...) -> None: ...

class GetAccessProfileRequest(_message.Message):
    __slots__ = ("access_profile_id", "name", "revision")
    ACCESS_PROFILE_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    REVISION_FIELD_NUMBER: _ClassVar[int]
    access_profile_id: str
    name: str
    revision: int
    def __init__(self, access_profile_id: _Optional[str] = ..., name: _Optional[str] = ..., revision: _Optional[int] = ...) -> None: ...

class GetAccessProfileResponse(_message.Message):
    __slots__ = ("access_profile",)
    ACCESS_PROFILE_FIELD_NUMBER: _ClassVar[int]
    access_profile: AccessProfile
    def __init__(self, access_profile: _Optional[_Union[AccessProfile, _Mapping]] = ...) -> None: ...

class CreateAccessProfileRequest(_message.Message):
    __slots__ = ("name", "entries")
    NAME_FIELD_NUMBER: _ClassVar[int]
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    name: str
    entries: _containers.RepeatedCompositeFieldContainer[AccessProfileEntry]
    def __init__(self, name: _Optional[str] = ..., entries: _Optional[_Iterable[_Union[AccessProfileEntry, _Mapping]]] = ...) -> None: ...

class CreateAccessProfileResponse(_message.Message):
    __slots__ = ("access_profile",)
    ACCESS_PROFILE_FIELD_NUMBER: _ClassVar[int]
    access_profile: AccessProfile
    def __init__(self, access_profile: _Optional[_Union[AccessProfile, _Mapping]] = ...) -> None: ...

class UpdateAccessProfileRequest(_message.Message):
    __slots__ = ("access_profile_id", "expected_revision", "entries", "direct_delivery_confirmation")
    ACCESS_PROFILE_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVISION_FIELD_NUMBER: _ClassVar[int]
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    DIRECT_DELIVERY_CONFIRMATION_FIELD_NUMBER: _ClassVar[int]
    access_profile_id: str
    expected_revision: int
    entries: _containers.RepeatedCompositeFieldContainer[AccessProfileEntry]
    direct_delivery_confirmation: DirectDeliveryConfirmation
    def __init__(self, access_profile_id: _Optional[str] = ..., expected_revision: _Optional[int] = ..., entries: _Optional[_Iterable[_Union[AccessProfileEntry, _Mapping]]] = ..., direct_delivery_confirmation: _Optional[_Union[DirectDeliveryConfirmation, _Mapping]] = ...) -> None: ...

class DirectDeliveryConfirmation(_message.Message):
    __slots__ = ("environment_ids",)
    ENVIRONMENT_IDS_FIELD_NUMBER: _ClassVar[int]
    environment_ids: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, environment_ids: _Optional[_Iterable[str]] = ...) -> None: ...

class UpdateAccessProfileResponse(_message.Message):
    __slots__ = ("access_profile", "reach")
    ACCESS_PROFILE_FIELD_NUMBER: _ClassVar[int]
    REACH_FIELD_NUMBER: _ClassVar[int]
    access_profile: AccessProfile
    reach: AccessProfileEditReach
    def __init__(self, access_profile: _Optional[_Union[AccessProfile, _Mapping]] = ..., reach: _Optional[_Union[AccessProfileEditReach, _Mapping]] = ...) -> None: ...

class AccessProfileEditReach(_message.Message):
    __slots__ = ("applied", "at_next_restart", "stopped")
    APPLIED_FIELD_NUMBER: _ClassVar[int]
    AT_NEXT_RESTART_FIELD_NUMBER: _ClassVar[int]
    STOPPED_FIELD_NUMBER: _ClassVar[int]
    applied: int
    at_next_restart: int
    stopped: int
    def __init__(self, applied: _Optional[int] = ..., at_next_restart: _Optional[int] = ..., stopped: _Optional[int] = ...) -> None: ...

class RenameAccessProfileRequest(_message.Message):
    __slots__ = ("access_profile_id", "expected_revision", "expected_name", "name")
    ACCESS_PROFILE_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVISION_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_NAME_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    access_profile_id: str
    expected_revision: int
    expected_name: str
    name: str
    def __init__(self, access_profile_id: _Optional[str] = ..., expected_revision: _Optional[int] = ..., expected_name: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class RenameAccessProfileResponse(_message.Message):
    __slots__ = ("access_profile",)
    ACCESS_PROFILE_FIELD_NUMBER: _ClassVar[int]
    access_profile: AccessProfile
    def __init__(self, access_profile: _Optional[_Union[AccessProfile, _Mapping]] = ...) -> None: ...

class DeleteAccessProfileRequest(_message.Message):
    __slots__ = ("access_profile_id", "expected_revision")
    ACCESS_PROFILE_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVISION_FIELD_NUMBER: _ClassVar[int]
    access_profile_id: str
    expected_revision: int
    def __init__(self, access_profile_id: _Optional[str] = ..., expected_revision: _Optional[int] = ...) -> None: ...

class DeleteAccessProfileResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class SetDefaultAccessProfileRequest(_message.Message):
    __slots__ = ("access_profile_id",)
    ACCESS_PROFILE_ID_FIELD_NUMBER: _ClassVar[int]
    access_profile_id: str
    def __init__(self, access_profile_id: _Optional[str] = ...) -> None: ...

class SetDefaultAccessProfileResponse(_message.Message):
    __slots__ = ("access_profile",)
    ACCESS_PROFILE_FIELD_NUMBER: _ClassVar[int]
    access_profile: AccessProfile
    def __init__(self, access_profile: _Optional[_Union[AccessProfile, _Mapping]] = ...) -> None: ...

class ListAccessProfileRevisionsRequest(_message.Message):
    __slots__ = ("access_profile_id", "page_size", "page_token")
    ACCESS_PROFILE_ID_FIELD_NUMBER: _ClassVar[int]
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    access_profile_id: str
    page_size: int
    page_token: str
    def __init__(self, access_profile_id: _Optional[str] = ..., page_size: _Optional[int] = ..., page_token: _Optional[str] = ...) -> None: ...

class AccessProfileRevision(_message.Message):
    __slots__ = ("access_profile", "created_at")
    ACCESS_PROFILE_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    access_profile: AccessProfile
    created_at: _timestamp_pb2.Timestamp
    def __init__(self, access_profile: _Optional[_Union[AccessProfile, _Mapping]] = ..., created_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ListAccessProfileRevisionsResponse(_message.Message):
    __slots__ = ("revisions", "next_page_token")
    REVISIONS_FIELD_NUMBER: _ClassVar[int]
    NEXT_PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    revisions: _containers.RepeatedCompositeFieldContainer[AccessProfileRevision]
    next_page_token: str
    def __init__(self, revisions: _Optional[_Iterable[_Union[AccessProfileRevision, _Mapping]]] = ..., next_page_token: _Optional[str] = ...) -> None: ...

class EnvironmentAccessProfileBinding(_message.Message):
    __slots__ = ("environment_id", "access_profile_id", "access_profile_revision")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    ACCESS_PROFILE_ID_FIELD_NUMBER: _ClassVar[int]
    ACCESS_PROFILE_REVISION_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    access_profile_id: str
    access_profile_revision: int
    def __init__(self, environment_id: _Optional[str] = ..., access_profile_id: _Optional[str] = ..., access_profile_revision: _Optional[int] = ...) -> None: ...

class GetEnvironmentAccessProfileRequest(_message.Message):
    __slots__ = ("environment_id",)
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    def __init__(self, environment_id: _Optional[str] = ...) -> None: ...

class GetEnvironmentAccessProfileResponse(_message.Message):
    __slots__ = ("binding", "personal_credentials_confirmed")
    BINDING_FIELD_NUMBER: _ClassVar[int]
    PERSONAL_CREDENTIALS_CONFIRMED_FIELD_NUMBER: _ClassVar[int]
    binding: EnvironmentAccessProfileBinding
    personal_credentials_confirmed: bool
    def __init__(self, binding: _Optional[_Union[EnvironmentAccessProfileBinding, _Mapping]] = ..., personal_credentials_confirmed: _Optional[bool] = ...) -> None: ...
