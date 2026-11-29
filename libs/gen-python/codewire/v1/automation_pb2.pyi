import datetime

from codewire.v1 import common_pb2 as _common_pb2
from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class AutomationActionKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    AUTOMATION_ACTION_KIND_UNSPECIFIED: _ClassVar[AutomationActionKind]
    AUTOMATION_ACTION_KIND_COMMAND: _ClassVar[AutomationActionKind]
    AUTOMATION_ACTION_KIND_AGENT_PROMPT: _ClassVar[AutomationActionKind]

class AutomationCadence(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    AUTOMATION_CADENCE_UNSPECIFIED: _ClassVar[AutomationCadence]
    AUTOMATION_CADENCE_DAILY: _ClassVar[AutomationCadence]
    AUTOMATION_CADENCE_WEEKLY: _ClassVar[AutomationCadence]

class AutomationRunTrigger(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    AUTOMATION_RUN_TRIGGER_UNSPECIFIED: _ClassVar[AutomationRunTrigger]
    AUTOMATION_RUN_TRIGGER_MANUAL: _ClassVar[AutomationRunTrigger]
    AUTOMATION_RUN_TRIGGER_SCHEDULED: _ClassVar[AutomationRunTrigger]

class AutomationRunStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    AUTOMATION_RUN_STATUS_UNSPECIFIED: _ClassVar[AutomationRunStatus]
    AUTOMATION_RUN_STATUS_PENDING: _ClassVar[AutomationRunStatus]
    AUTOMATION_RUN_STATUS_STARTING: _ClassVar[AutomationRunStatus]
    AUTOMATION_RUN_STATUS_RUNNING: _ClassVar[AutomationRunStatus]
    AUTOMATION_RUN_STATUS_SUCCEEDED: _ClassVar[AutomationRunStatus]
    AUTOMATION_RUN_STATUS_FAILED: _ClassVar[AutomationRunStatus]
AUTOMATION_ACTION_KIND_UNSPECIFIED: AutomationActionKind
AUTOMATION_ACTION_KIND_COMMAND: AutomationActionKind
AUTOMATION_ACTION_KIND_AGENT_PROMPT: AutomationActionKind
AUTOMATION_CADENCE_UNSPECIFIED: AutomationCadence
AUTOMATION_CADENCE_DAILY: AutomationCadence
AUTOMATION_CADENCE_WEEKLY: AutomationCadence
AUTOMATION_RUN_TRIGGER_UNSPECIFIED: AutomationRunTrigger
AUTOMATION_RUN_TRIGGER_MANUAL: AutomationRunTrigger
AUTOMATION_RUN_TRIGGER_SCHEDULED: AutomationRunTrigger
AUTOMATION_RUN_STATUS_UNSPECIFIED: AutomationRunStatus
AUTOMATION_RUN_STATUS_PENDING: AutomationRunStatus
AUTOMATION_RUN_STATUS_STARTING: AutomationRunStatus
AUTOMATION_RUN_STATUS_RUNNING: AutomationRunStatus
AUTOMATION_RUN_STATUS_SUCCEEDED: AutomationRunStatus
AUTOMATION_RUN_STATUS_FAILED: AutomationRunStatus

class Automation(_message.Message):
    __slots__ = ("id", "org_id", "owner_user_id", "name", "action_kind", "action_agent", "action_input", "preset_id", "project_spec", "cadence", "weekday", "local_time", "timezone", "paused", "next_run_at", "created_at", "updated_at", "latest_run")
    ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    OWNER_USER_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    ACTION_KIND_FIELD_NUMBER: _ClassVar[int]
    ACTION_AGENT_FIELD_NUMBER: _ClassVar[int]
    ACTION_INPUT_FIELD_NUMBER: _ClassVar[int]
    PRESET_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_SPEC_FIELD_NUMBER: _ClassVar[int]
    CADENCE_FIELD_NUMBER: _ClassVar[int]
    WEEKDAY_FIELD_NUMBER: _ClassVar[int]
    LOCAL_TIME_FIELD_NUMBER: _ClassVar[int]
    TIMEZONE_FIELD_NUMBER: _ClassVar[int]
    PAUSED_FIELD_NUMBER: _ClassVar[int]
    NEXT_RUN_AT_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    LATEST_RUN_FIELD_NUMBER: _ClassVar[int]
    id: str
    org_id: str
    owner_user_id: str
    name: str
    action_kind: AutomationActionKind
    action_agent: str
    action_input: str
    preset_id: str
    project_spec: _common_pb2.ProjectSpec
    cadence: AutomationCadence
    weekday: int
    local_time: str
    timezone: str
    paused: bool
    next_run_at: _timestamp_pb2.Timestamp
    created_at: _timestamp_pb2.Timestamp
    updated_at: _timestamp_pb2.Timestamp
    latest_run: AutomationRun
    def __init__(self, id: _Optional[str] = ..., org_id: _Optional[str] = ..., owner_user_id: _Optional[str] = ..., name: _Optional[str] = ..., action_kind: _Optional[_Union[AutomationActionKind, str]] = ..., action_agent: _Optional[str] = ..., action_input: _Optional[str] = ..., preset_id: _Optional[str] = ..., project_spec: _Optional[_Union[_common_pb2.ProjectSpec, _Mapping]] = ..., cadence: _Optional[_Union[AutomationCadence, str]] = ..., weekday: _Optional[int] = ..., local_time: _Optional[str] = ..., timezone: _Optional[str] = ..., paused: _Optional[bool] = ..., next_run_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., created_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., updated_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., latest_run: _Optional[_Union[AutomationRun, _Mapping]] = ...) -> None: ...

class AutomationRun(_message.Message):
    __slots__ = ("id", "org_id", "automation_id", "owner_user_id", "trigger", "occurrence_key", "status", "environment_id", "output", "error_code", "error_message", "started_at", "finished_at", "created_at")
    ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATION_ID_FIELD_NUMBER: _ClassVar[int]
    OWNER_USER_ID_FIELD_NUMBER: _ClassVar[int]
    TRIGGER_FIELD_NUMBER: _ClassVar[int]
    OCCURRENCE_KEY_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    STARTED_AT_FIELD_NUMBER: _ClassVar[int]
    FINISHED_AT_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    id: str
    org_id: str
    automation_id: str
    owner_user_id: str
    trigger: AutomationRunTrigger
    occurrence_key: str
    status: AutomationRunStatus
    environment_id: str
    output: str
    error_code: str
    error_message: str
    started_at: _timestamp_pb2.Timestamp
    finished_at: _timestamp_pb2.Timestamp
    created_at: _timestamp_pb2.Timestamp
    def __init__(self, id: _Optional[str] = ..., org_id: _Optional[str] = ..., automation_id: _Optional[str] = ..., owner_user_id: _Optional[str] = ..., trigger: _Optional[_Union[AutomationRunTrigger, str]] = ..., occurrence_key: _Optional[str] = ..., status: _Optional[_Union[AutomationRunStatus, str]] = ..., environment_id: _Optional[str] = ..., output: _Optional[str] = ..., error_code: _Optional[str] = ..., error_message: _Optional[str] = ..., started_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., finished_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., created_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class ListAutomationsRequest(_message.Message):
    __slots__ = ("org_id",)
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    def __init__(self, org_id: _Optional[str] = ...) -> None: ...

class ListAutomationsResponse(_message.Message):
    __slots__ = ("automations",)
    AUTOMATIONS_FIELD_NUMBER: _ClassVar[int]
    automations: _containers.RepeatedCompositeFieldContainer[Automation]
    def __init__(self, automations: _Optional[_Iterable[_Union[Automation, _Mapping]]] = ...) -> None: ...

class GetAutomationRequest(_message.Message):
    __slots__ = ("org_id", "automation_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    automation_id: str
    def __init__(self, org_id: _Optional[str] = ..., automation_id: _Optional[str] = ...) -> None: ...

class GetAutomationResponse(_message.Message):
    __slots__ = ("automation",)
    AUTOMATION_FIELD_NUMBER: _ClassVar[int]
    automation: Automation
    def __init__(self, automation: _Optional[_Union[Automation, _Mapping]] = ...) -> None: ...

class CreateAutomationRequest(_message.Message):
    __slots__ = ("org_id", "name", "action_kind", "action_agent", "action_input", "preset_id", "project_spec", "cadence", "weekday", "local_time", "timezone")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    ACTION_KIND_FIELD_NUMBER: _ClassVar[int]
    ACTION_AGENT_FIELD_NUMBER: _ClassVar[int]
    ACTION_INPUT_FIELD_NUMBER: _ClassVar[int]
    PRESET_ID_FIELD_NUMBER: _ClassVar[int]
    PROJECT_SPEC_FIELD_NUMBER: _ClassVar[int]
    CADENCE_FIELD_NUMBER: _ClassVar[int]
    WEEKDAY_FIELD_NUMBER: _ClassVar[int]
    LOCAL_TIME_FIELD_NUMBER: _ClassVar[int]
    TIMEZONE_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    name: str
    action_kind: AutomationActionKind
    action_agent: str
    action_input: str
    preset_id: str
    project_spec: _common_pb2.ProjectSpec
    cadence: AutomationCadence
    weekday: int
    local_time: str
    timezone: str
    def __init__(self, org_id: _Optional[str] = ..., name: _Optional[str] = ..., action_kind: _Optional[_Union[AutomationActionKind, str]] = ..., action_agent: _Optional[str] = ..., action_input: _Optional[str] = ..., preset_id: _Optional[str] = ..., project_spec: _Optional[_Union[_common_pb2.ProjectSpec, _Mapping]] = ..., cadence: _Optional[_Union[AutomationCadence, str]] = ..., weekday: _Optional[int] = ..., local_time: _Optional[str] = ..., timezone: _Optional[str] = ...) -> None: ...

class CreateAutomationResponse(_message.Message):
    __slots__ = ("automation",)
    AUTOMATION_FIELD_NUMBER: _ClassVar[int]
    automation: Automation
    def __init__(self, automation: _Optional[_Union[Automation, _Mapping]] = ...) -> None: ...

class UpdateAutomationRequest(_message.Message):
    __slots__ = ("org_id", "automation_id", "name", "action_kind", "action_agent", "action_input", "preset_id", "clear_preset", "apply_preset", "project_spec", "cadence", "weekday", "local_time", "timezone", "paused")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATION_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    ACTION_KIND_FIELD_NUMBER: _ClassVar[int]
    ACTION_AGENT_FIELD_NUMBER: _ClassVar[int]
    ACTION_INPUT_FIELD_NUMBER: _ClassVar[int]
    PRESET_ID_FIELD_NUMBER: _ClassVar[int]
    CLEAR_PRESET_FIELD_NUMBER: _ClassVar[int]
    APPLY_PRESET_FIELD_NUMBER: _ClassVar[int]
    PROJECT_SPEC_FIELD_NUMBER: _ClassVar[int]
    CADENCE_FIELD_NUMBER: _ClassVar[int]
    WEEKDAY_FIELD_NUMBER: _ClassVar[int]
    LOCAL_TIME_FIELD_NUMBER: _ClassVar[int]
    TIMEZONE_FIELD_NUMBER: _ClassVar[int]
    PAUSED_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    automation_id: str
    name: str
    action_kind: AutomationActionKind
    action_agent: str
    action_input: str
    preset_id: str
    clear_preset: bool
    apply_preset: bool
    project_spec: _common_pb2.ProjectSpec
    cadence: AutomationCadence
    weekday: int
    local_time: str
    timezone: str
    paused: bool
    def __init__(self, org_id: _Optional[str] = ..., automation_id: _Optional[str] = ..., name: _Optional[str] = ..., action_kind: _Optional[_Union[AutomationActionKind, str]] = ..., action_agent: _Optional[str] = ..., action_input: _Optional[str] = ..., preset_id: _Optional[str] = ..., clear_preset: _Optional[bool] = ..., apply_preset: _Optional[bool] = ..., project_spec: _Optional[_Union[_common_pb2.ProjectSpec, _Mapping]] = ..., cadence: _Optional[_Union[AutomationCadence, str]] = ..., weekday: _Optional[int] = ..., local_time: _Optional[str] = ..., timezone: _Optional[str] = ..., paused: _Optional[bool] = ...) -> None: ...

class UpdateAutomationResponse(_message.Message):
    __slots__ = ("automation",)
    AUTOMATION_FIELD_NUMBER: _ClassVar[int]
    automation: Automation
    def __init__(self, automation: _Optional[_Union[Automation, _Mapping]] = ...) -> None: ...

class DeleteAutomationRequest(_message.Message):
    __slots__ = ("org_id", "automation_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    automation_id: str
    def __init__(self, org_id: _Optional[str] = ..., automation_id: _Optional[str] = ...) -> None: ...

class DeleteAutomationResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class RunAutomationRequest(_message.Message):
    __slots__ = ("org_id", "automation_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    automation_id: str
    def __init__(self, org_id: _Optional[str] = ..., automation_id: _Optional[str] = ...) -> None: ...

class RunAutomationResponse(_message.Message):
    __slots__ = ("run",)
    RUN_FIELD_NUMBER: _ClassVar[int]
    run: AutomationRun
    def __init__(self, run: _Optional[_Union[AutomationRun, _Mapping]] = ...) -> None: ...

class ListAutomationRunsRequest(_message.Message):
    __slots__ = ("org_id", "automation_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATION_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    automation_id: str
    def __init__(self, org_id: _Optional[str] = ..., automation_id: _Optional[str] = ...) -> None: ...

class ListAutomationRunsResponse(_message.Message):
    __slots__ = ("runs",)
    RUNS_FIELD_NUMBER: _ClassVar[int]
    runs: _containers.RepeatedCompositeFieldContainer[AutomationRun]
    def __init__(self, runs: _Optional[_Iterable[_Union[AutomationRun, _Mapping]]] = ...) -> None: ...

class GetAutomationRunRequest(_message.Message):
    __slots__ = ("org_id", "automation_id", "run_id")
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    AUTOMATION_ID_FIELD_NUMBER: _ClassVar[int]
    RUN_ID_FIELD_NUMBER: _ClassVar[int]
    org_id: str
    automation_id: str
    run_id: str
    def __init__(self, org_id: _Optional[str] = ..., automation_id: _Optional[str] = ..., run_id: _Optional[str] = ...) -> None: ...

class GetAutomationRunResponse(_message.Message):
    __slots__ = ("run",)
    RUN_FIELD_NUMBER: _ClassVar[int]
    run: AutomationRun
    def __init__(self, run: _Optional[_Union[AutomationRun, _Mapping]] = ...) -> None: ...
