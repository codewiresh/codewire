"""Compatibility shims for optional OpenHands and Codewire runtime imports.

When ``openhands`` is installed, ``CodewireRuntime`` directly subclasses
``openhands.runtime.impl.action_execution.action_execution_client.ActionExecutionClient``
and emits OpenHands's native Observation/Error types. When ``openhands`` is not
installed (for example during offline repository unit tests or standalone SDK
bridge runs), lightweight protocol-equivalent types are used instead.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

_FALLBACK_RUNTIME_REGISTRY: dict[str, type[Any]] = {}


class CodewireRuntimeError(RuntimeError):
    """Base error raised by the Codewire OpenHands runtime."""


class OutputLimitExceededError(CodewireRuntimeError):
    """Raised when command output or file read/write exceeds configured limits."""

    def __init__(self, message: str, *, truncated_output: str | None = None) -> None:
        self.truncated_output = truncated_output
        super().__init__(message)


try:
    from openhands.runtime.impl.action_execution.action_execution_client import (
        ActionExecutionClient as _OHActionExecutionClient,
    )

    OPENHANDS_INSTALLED = True
except ImportError:
    OPENHANDS_INSTALLED = False

    class _OHActionExecutionClient:  # type: ignore[no-redef]
        """Fallback matching OpenHands's ``ActionExecutionClient`` surface."""

        def __init__(
            self,
            config: Any = None,
            event_stream: Any = None,
            llm_registry: Any = None,
            sid: str = "default",
            plugins: list[Any] | None = None,
            env_vars: dict[str, str] | None = None,
            status_callback: Any = None,
            attach_to_existing: bool = False,
            headless_mode: bool = True,
            user_id: str | None = None,
            git_provider_tokens: Any = None,
            vcs_provider_tokens: Any = None,
            **kwargs: Any,
        ) -> None:
            self.config = config
            self.event_stream = event_stream
            self.llm_registry = llm_registry
            self.sid = sid
            self.plugins = list(plugins) if plugins else []
            self.env_vars = dict(env_vars) if env_vars else {}
            self.status_callback = status_callback
            self.attach_to_existing = attach_to_existing
            self.headless_mode = headless_mode
            self.user_id = user_id
            self.git_provider_tokens = git_provider_tokens or vcs_provider_tokens
            self.api_url: str = ""
            self.session_api_key: str | None = None
            self.runtime_initialized: bool = False
            self._runtime_closed: bool = False
            self._extra_kwargs = dict(kwargs)

        def setup_initial_env(self) -> None:
            self.runtime_initialized = True

        def close(self) -> None:
            self._runtime_closed = True


try:
    from openhands.events.action import (
        CmdRunAction as _OHCmdRunAction,
        FileEditAction as _OHFileEditAction,
        FileReadAction as _OHFileReadAction,
        FileWriteAction as _OHFileWriteAction,
    )
    from openhands.events.observation import (
        CmdOutputObservation as _OHCmdOutputObservation,
        ErrorObservation as _OHErrorObservation,
        FileEditObservation as _OHFileEditObservation,
        FileReadObservation as _OHFileReadObservation,
        FileWriteObservation as _OHFileWriteObservation,
    )
except ImportError:

    @dataclass
    class _OHCmdRunAction:  # type: ignore[no-redef]
        command: str
        is_input: bool = False
        thought: str = ""
        blocking: bool = False
        is_static: bool = False
        cwd: str | None = None
        hidden: bool = False
        timeout: float | None = None

    @dataclass
    class _OHFileReadAction:  # type: ignore[no-redef]
        path: str
        start: int = 0
        end: int = -1
        thought: str = ""
        impl_source: str = "default"
        view_range: list[int] | None = None

    @dataclass
    class _OHFileWriteAction:  # type: ignore[no-redef]
        path: str
        content: str
        start: int = 0
        end: int = -1
        thought: str = ""

    @dataclass
    class _OHFileEditAction:  # type: ignore[no-redef]
        path: str
        command: str = "str_replace"
        file_text: str | None = None
        old_str: str | None = None
        new_str: str | None = None
        insert_line: int | None = None
        content: str = ""
        start: int = 1
        end: int = -1
        thought: str = ""

    @dataclass
    class _OHCmdOutputObservation:  # type: ignore[no-redef]
        content: str
        command: str
        exit_code: int = 0
        command_id: int = -1
        metadata: dict[str, Any] = field(default_factory=dict)

    @dataclass
    class _OHFileReadObservation:  # type: ignore[no-redef]
        content: str
        path: str
        impl_source: str = "default"

    @dataclass
    class _OHFileWriteObservation:  # type: ignore[no-redef]
        content: str
        path: str

    @dataclass
    class _OHFileEditObservation:  # type: ignore[no-redef]
        content: str
        path: str
        prev_exist: bool = True
        old_content: str | None = None
        new_content: str | None = None
        impl_source: str = "default"
        diff: str = ""

    @dataclass
    class _OHErrorObservation:  # type: ignore[no-redef]
        content: str
        error_id: str = ""


try:
    from openhands.core.exceptions import (
        AgentRuntimeDisconnectedError as _OHAgentRuntimeDisconnectedError,
        AgentRuntimeTimeoutError as _OHAgentRuntimeTimeoutError,
        AgentRuntimeUnavailableError as _OHAgentRuntimeUnavailableError,
    )
except ImportError:

    class _OHAgentRuntimeUnavailableError(CodewireRuntimeError):  # type: ignore[no-redef]
        """Fallback matching ``openhands.core.exceptions.AgentRuntimeUnavailableError``."""

    class _OHAgentRuntimeDisconnectedError(_OHAgentRuntimeUnavailableError):  # type: ignore[no-redef]
        """Fallback matching ``openhands.core.exceptions.AgentRuntimeDisconnectedError``."""

    class _OHAgentRuntimeTimeoutError(_OHAgentRuntimeUnavailableError):  # type: ignore[no-redef]
        """Fallback matching ``openhands.core.exceptions.AgentRuntimeTimeoutError``."""


try:
    from openhands.runtime.utils.command import (
        get_action_execution_server_startup_command as _oh_startup_command,
    )
except ImportError:
    _oh_startup_command = None


ActionExecutionClient = _OHActionExecutionClient
CmdRunAction = _OHCmdRunAction
FileReadAction = _OHFileReadAction
FileWriteAction = _OHFileWriteAction
FileEditAction = _OHFileEditAction
CmdOutputObservation = _OHCmdOutputObservation
FileReadObservation = _OHFileReadObservation
FileWriteObservation = _OHFileWriteObservation
FileEditObservation = _OHFileEditObservation
ErrorObservation = _OHErrorObservation
AgentRuntimeUnavailableError = _OHAgentRuntimeUnavailableError
AgentRuntimeDisconnectedError = _OHAgentRuntimeDisconnectedError
AgentRuntimeTimeoutError = _OHAgentRuntimeTimeoutError
get_openhands_startup_command = _oh_startup_command


def load_codewire_sandbox_cls() -> Any:
    """Import ``codewire.Sandbox`` lazily so unit tests can inject a mock class."""
    from codewire import Sandbox

    return Sandbox


def is_not_found_error(exc: BaseException) -> bool:
    """Return True when ``exc`` represents a Codewire 404 / NotFoundError."""
    if getattr(exc, "status", None) == 404:
        return True
    try:
        from codewire.errors import NotFoundError
    except ImportError:
        return False
    return isinstance(exc, NotFoundError)


def is_destroying_error(exc: BaseException) -> bool:
    """Return True when ``exc`` represents a 409 destruction-in-progress error."""
    if getattr(exc, "status", None) != 409:
        return False
    text = f"{getattr(exc, 'detail', '')} {exc}".lower()
    return "destruct" in text or "delet" in text


def is_permission_denied_error(exc: BaseException) -> bool:
    """Return True when ``exc`` represents a Codewire 403 / PermissionDeniedError."""
    if getattr(exc, "status", None) == 403:
        return True
    try:
        from codewire.errors import PermissionDeniedError
    except ImportError:
        return False
    return isinstance(exc, PermissionDeniedError)


def is_timeout_error(exc: BaseException) -> bool:
    """Return True when ``exc`` represents a Codewire timeout error."""
    if isinstance(exc, TimeoutError):
        return True
    if getattr(exc, "status", None) == 504 or getattr(exc, "reason", None) == "TIMEOUT":
        return True
    try:
        from codewire.errors import TimeoutError as CodewireTimeoutError
    except ImportError:
        return False
    return isinstance(exc, CodewireTimeoutError)


def register_with_openhands(runtime_cls: type[Any] | None = None, *, name: str = "codewire") -> type[Any]:
    """Register ``CodewireRuntime`` in OpenHands's runtime registry when available."""
    if runtime_cls is None:
        from codewire_openhands.runtime import CodewireRuntime

        runtime_cls = CodewireRuntime

    _FALLBACK_RUNTIME_REGISTRY[name] = runtime_cls
    try:
        import openhands.runtime as oh_runtime
    except ImportError:
        return runtime_cls

    registry = getattr(oh_runtime, "RUNTIME_CLS_MAP", None)
    if isinstance(registry, dict):
        registry[name] = runtime_cls
    return runtime_cls
