from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class EnvironmentInboundChannels(_message.Message):
    __slots__ = ("environment_id", "enabled", "agent", "wake_on_event", "gmail_enabled", "gmail_filter", "slack_enabled", "slack_channel_ids", "messaging_enabled", "messaging_allowed_senders", "messaging_webhook_path", "messaging_webhook_secret_configured", "messaging_verified_sender", "messaging_default")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    AGENT_FIELD_NUMBER: _ClassVar[int]
    WAKE_ON_EVENT_FIELD_NUMBER: _ClassVar[int]
    GMAIL_ENABLED_FIELD_NUMBER: _ClassVar[int]
    GMAIL_FILTER_FIELD_NUMBER: _ClassVar[int]
    SLACK_ENABLED_FIELD_NUMBER: _ClassVar[int]
    SLACK_CHANNEL_IDS_FIELD_NUMBER: _ClassVar[int]
    MESSAGING_ENABLED_FIELD_NUMBER: _ClassVar[int]
    MESSAGING_ALLOWED_SENDERS_FIELD_NUMBER: _ClassVar[int]
    MESSAGING_WEBHOOK_PATH_FIELD_NUMBER: _ClassVar[int]
    MESSAGING_WEBHOOK_SECRET_CONFIGURED_FIELD_NUMBER: _ClassVar[int]
    MESSAGING_VERIFIED_SENDER_FIELD_NUMBER: _ClassVar[int]
    MESSAGING_DEFAULT_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    enabled: bool
    agent: str
    wake_on_event: bool
    gmail_enabled: bool
    gmail_filter: str
    slack_enabled: bool
    slack_channel_ids: _containers.RepeatedScalarFieldContainer[str]
    messaging_enabled: bool
    messaging_allowed_senders: _containers.RepeatedScalarFieldContainer[str]
    messaging_webhook_path: str
    messaging_webhook_secret_configured: bool
    messaging_verified_sender: str
    messaging_default: bool
    def __init__(self, environment_id: _Optional[str] = ..., enabled: _Optional[bool] = ..., agent: _Optional[str] = ..., wake_on_event: _Optional[bool] = ..., gmail_enabled: _Optional[bool] = ..., gmail_filter: _Optional[str] = ..., slack_enabled: _Optional[bool] = ..., slack_channel_ids: _Optional[_Iterable[str]] = ..., messaging_enabled: _Optional[bool] = ..., messaging_allowed_senders: _Optional[_Iterable[str]] = ..., messaging_webhook_path: _Optional[str] = ..., messaging_webhook_secret_configured: _Optional[bool] = ..., messaging_verified_sender: _Optional[str] = ..., messaging_default: _Optional[bool] = ...) -> None: ...

class GetEnvironmentInboundChannelsRequest(_message.Message):
    __slots__ = ("org_id", "environment_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    environment_id: str
    def __init__(self, org_id: _Optional[str] = ..., environment_id: _Optional[str] = ...) -> None: ...

class GetEnvironmentInboundChannelsResponse(_message.Message):
    __slots__ = ("inbound_channels",)
    INBOUND_CHANNELS_FIELD_NUMBER: _ClassVar[int]
    inbound_channels: EnvironmentInboundChannels
    def __init__(self, inbound_channels: _Optional[_Union[EnvironmentInboundChannels, _Mapping]] = ...) -> None: ...

class SetEnvironmentInboundChannelsRequest(_message.Message):
    __slots__ = ("org_id", "inbound_channels", "messaging_webhook_secret")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    INBOUND_CHANNELS_FIELD_NUMBER: _ClassVar[int]
    MESSAGING_WEBHOOK_SECRET_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    inbound_channels: EnvironmentInboundChannels
    messaging_webhook_secret: str
    def __init__(self, org_id: _Optional[str] = ..., inbound_channels: _Optional[_Union[EnvironmentInboundChannels, _Mapping]] = ..., messaging_webhook_secret: _Optional[str] = ...) -> None: ...

class SetEnvironmentInboundChannelsResponse(_message.Message):
    __slots__ = ("inbound_channels",)
    INBOUND_CHANNELS_FIELD_NUMBER: _ClassVar[int]
    inbound_channels: EnvironmentInboundChannels
    def __init__(self, inbound_channels: _Optional[_Union[EnvironmentInboundChannels, _Mapping]] = ...) -> None: ...

class StartSendbluePairingRequest(_message.Message):
    __slots__ = ("org_id", "phone_number")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PHONE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    phone_number: str
    def __init__(self, org_id: _Optional[str] = ..., phone_number: _Optional[str] = ...) -> None: ...

class StartSendbluePairingResponse(_message.Message):
    __slots__ = ("pairing_id", "code", "sendblue_number", "phone_number", "expires_at_unix")
    PAIRING_ID_FIELD_NUMBER: _ClassVar[int]
    CODE_FIELD_NUMBER: _ClassVar[int]
    SENDBLUE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    PHONE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    pairing_id: str
    code: str
    sendblue_number: str
    phone_number: str
    expires_at_unix: int
    def __init__(self, pairing_id: _Optional[str] = ..., code: _Optional[str] = ..., sendblue_number: _Optional[str] = ..., phone_number: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class CheckSendbluePairingRequest(_message.Message):
    __slots__ = ("org_id", "pairing_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PAIRING_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    pairing_id: str
    def __init__(self, org_id: _Optional[str] = ..., pairing_id: _Optional[str] = ...) -> None: ...

class CheckSendbluePairingResponse(_message.Message):
    __slots__ = ("status", "phone_number", "sendblue_number", "expires_at_unix")
    STATUS_FIELD_NUMBER: _ClassVar[int]
    PHONE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    SENDBLUE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    status: str
    phone_number: str
    sendblue_number: str
    expires_at_unix: int
    def __init__(self, status: _Optional[str] = ..., phone_number: _Optional[str] = ..., sendblue_number: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class CompleteSendbluePairingRequest(_message.Message):
    __slots__ = ("org_id", "pairing_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    PAIRING_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    pairing_id: str
    def __init__(self, org_id: _Optional[str] = ..., pairing_id: _Optional[str] = ...) -> None: ...

class CompleteSendbluePairingResponse(_message.Message):
    __slots__ = ("phone_number",)
    PHONE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    phone_number: str
    def __init__(self, phone_number: _Optional[str] = ...) -> None: ...
