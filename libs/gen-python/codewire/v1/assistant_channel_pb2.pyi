from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class EnvironmentInboundChannels(_message.Message):
    __slots__ = ("environment_id", "enabled", "agent", "wake_on_event", "gmail_enabled", "gmail_filter", "slack_enabled", "slack_channel_ids", "messaging_enabled", "messaging_allowed_senders", "messaging_webhook_path", "messaging_webhook_secret_configured")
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
    def __init__(self, environment_id: _Optional[str] = ..., enabled: _Optional[bool] = ..., agent: _Optional[str] = ..., wake_on_event: _Optional[bool] = ..., gmail_enabled: _Optional[bool] = ..., gmail_filter: _Optional[str] = ..., slack_enabled: _Optional[bool] = ..., slack_channel_ids: _Optional[_Iterable[str]] = ..., messaging_enabled: _Optional[bool] = ..., messaging_allowed_senders: _Optional[_Iterable[str]] = ..., messaging_webhook_path: _Optional[str] = ..., messaging_webhook_secret_configured: _Optional[bool] = ...) -> None: ...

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
