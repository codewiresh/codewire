"""Codewire remote sandbox runtime backend for OpenHands."""

from codewire_openhands._compat import (
    AgentRuntimeDisconnectedError,
    AgentRuntimeTimeoutError,
    AgentRuntimeUnavailableError,
    CodewireRuntimeError,
    OutputLimitExceededError,
    register_with_openhands,
)
from codewire_openhands.config import (
    CodewireRuntimeConfig,
    CodewireRuntimeLimits,
    PauseMode,
    RuntimeMode,
)
from codewire_openhands.runtime import CodewireRuntime, ExecCommandResult

__all__ = [
    "AgentRuntimeDisconnectedError",
    "AgentRuntimeTimeoutError",
    "AgentRuntimeUnavailableError",
    "CodewireRuntime",
    "CodewireRuntimeConfig",
    "CodewireRuntimeError",
    "CodewireRuntimeLimits",
    "ExecCommandResult",
    "OutputLimitExceededError",
    "PauseMode",
    "RuntimeMode",
    "register_with_openhands",
]
