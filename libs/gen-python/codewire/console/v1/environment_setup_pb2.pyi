from codewire.v1 import preset_pb2 as _preset_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class GetEnvironmentCreateOptionsRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class GetEnvironmentCreateOptionsResponse(_message.Message):
    __slots__ = ("presets", "preview_base_domain", "confidential_available", "regions")
    PRESETS_FIELD_NUMBER: _ClassVar[int]
    PREVIEW_BASE_DOMAIN_FIELD_NUMBER: _ClassVar[int]
    CONFIDENTIAL_AVAILABLE_FIELD_NUMBER: _ClassVar[int]
    REGIONS_FIELD_NUMBER: _ClassVar[int]
    presets: _containers.RepeatedCompositeFieldContainer[_preset_pb2.Preset]
    preview_base_domain: str
    confidential_available: bool
    regions: _containers.RepeatedCompositeFieldContainer[RegionOption]
    def __init__(self, presets: _Optional[_Iterable[_Union[_preset_pb2.Preset, _Mapping]]] = ..., preview_base_domain: _Optional[str] = ..., confidential_available: _Optional[bool] = ..., regions: _Optional[_Iterable[_Union[RegionOption, _Mapping]]] = ...) -> None: ...

class RegionOption(_message.Message):
    __slots__ = ("id", "label", "preview_base_domain", "is_default")
    ID_FIELD_NUMBER: _ClassVar[int]
    LABEL_FIELD_NUMBER: _ClassVar[int]
    PREVIEW_BASE_DOMAIN_FIELD_NUMBER: _ClassVar[int]
    IS_DEFAULT_FIELD_NUMBER: _ClassVar[int]
    id: str
    label: str
    preview_base_domain: str
    is_default: bool
    def __init__(self, id: _Optional[str] = ..., label: _Optional[str] = ..., preview_base_domain: _Optional[str] = ..., is_default: _Optional[bool] = ...) -> None: ...

class IssueTerminalTicketRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class IssueTerminalTicketResponse(_message.Message):
    __slots__ = ("ticket",)
    TICKET_FIELD_NUMBER: _ClassVar[int]
    ticket: str
    def __init__(self, ticket: _Optional[str] = ...) -> None: ...
