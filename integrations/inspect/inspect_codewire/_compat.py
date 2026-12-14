"""Compatibility shims for optional Inspect AI and Codewire runtime imports.

When ``inspect_ai`` is installed, ``CodewireSandboxEnvironment`` directly
subclasses ``inspect_ai.util.SandboxEnvironment`` and registers itself via
``@sandboxenv(name="codewire")``. When ``inspect_ai`` is absent (such as during
offline unit tests), faithful protocol-compatible equivalents are provided.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable, Generic, Literal, TypeVar, overload

T = TypeVar("T", str, bytes)

_FALLBACK_REGISTRY: dict[str, type[Any]] = {}

try:
    from inspect_ai.util import (
        ExecResult as InspectExecResult,
        OutputLimitExceededError as InspectOutputLimitExceededError,
        SandboxConnection as InspectSandboxConnection,
        SandboxEnvironment as InspectSandboxEnvironment,
        SandboxEnvironmentConfigType as InspectSandboxEnvironmentConfigType,
        SandboxEnvironmentLimits as InspectSandboxEnvironmentLimits,
        sandboxenv as inspect_sandboxenv,
    )

    INSPECT_AI_INSTALLED = True
except ImportError:
    INSPECT_AI_INSTALLED = False

    class InspectOutputLimitExceededError(Exception):  # type: ignore[no-redef]
        """Fallback matching ``inspect_ai.util.OutputLimitExceededError``."""

        def __init__(self, limit_str: str, truncated_output: str | None) -> None:
            self.limit_str = limit_str
            self.truncated_output = truncated_output
            super().__init__(f"Output exceeded limit of {limit_str}")

    class InspectSandboxEnvironmentLimits:  # type: ignore[no-redef]
        """Fallback matching ``inspect_ai.util.SandboxEnvironmentLimits``."""

        MAX_EXEC_OUTPUT_SIZE = 10 * 1024 * 1024
        MAX_EXEC_OUTPUT_SIZE_STR = "10 MiB"
        MAX_READ_FILE_SIZE = 100 * 1024 * 1024
        MAX_READ_FILE_SIZE_STR = "100 MiB"

    @dataclass
    class InspectExecResult(Generic[T]):  # type: ignore[no-redef]
        """Fallback matching ``inspect_ai.util.ExecResult``."""

        success: bool
        returncode: int
        stdout: T
        stderr: T

    @dataclass
    class InspectSandboxConnection:  # type: ignore[no-redef]
        """Fallback matching ``inspect_ai.util.SandboxConnection``."""

        type: str
        command: str
        vscode_command: list[Any] | None = None
        container: str | None = None

    InspectSandboxEnvironmentConfigType = Any

    def inspect_sandboxenv(name: str) -> Callable[[type[Any]], type[Any]]:  # type: ignore[no-redef]
        def decorator(cls: type[Any]) -> type[Any]:
            _FALLBACK_REGISTRY[name] = cls
            return cls

        return decorator

    class InspectSandboxEnvironment(ABC):  # type: ignore[no-redef]
        """Fallback matching ``inspect_ai.util.SandboxEnvironment``."""

        @classmethod
        def config_files(cls) -> list[str]:
            return []

        @classmethod
        def config_deserialize(cls, config: dict[str, Any]) -> Any:
            return config

        @classmethod
        def default_concurrency(cls) -> int | None:
            return None

        @classmethod
        async def task_init(
            cls,
            task_name: str,
            config: Any | None,
        ) -> None:
            pass

        @classmethod
        async def task_cleanup(
            cls,
            task_name: str,
            config: Any | None,
            cleanup: bool,
        ) -> None:
            pass

        @classmethod
        @abstractmethod
        async def sample_init(
            cls,
            task_name: str,
            config: Any | None,
            metadata: dict[str, str],
        ) -> dict[str, InspectSandboxEnvironment]:
            raise NotImplementedError

        @classmethod
        @abstractmethod
        async def sample_cleanup(
            cls,
            task_name: str,
            config: Any | None,
            environments: dict[str, InspectSandboxEnvironment],
            interrupted: bool,
        ) -> None:
            raise NotImplementedError

        @classmethod
        async def cli_cleanup(cls, id: str | None) -> None:
            pass

        @abstractmethod
        async def exec(
            self,
            cmd: list[str],
            input: str | bytes | None = None,
            cwd: str | None = None,
            env: dict[str, str] | None = None,
            user: str | None = None,
            timeout: int | None = None,
            timeout_retry: bool = True,
            concurrency: bool = True,
        ) -> InspectExecResult[str]:
            raise NotImplementedError

        @abstractmethod
        async def write_file(
            self,
            file: str,
            contents: str | bytes,
            *,
            user: str | None = None,
        ) -> None:
            raise NotImplementedError

        @overload
        async def read_file(
            self,
            file: str,
            text: Literal[True] = True,
            *,
            user: str | None = None,
        ) -> str: ...

        @overload
        async def read_file(
            self,
            file: str,
            text: Literal[False],
            *,
            user: str | None = None,
        ) -> bytes: ...

        @abstractmethod
        async def read_file(
            self,
            file: str,
            text: bool = True,
            *,
            user: str | None = None,
        ) -> str | bytes:
            raise NotImplementedError

        async def connection(self, *, user: str | None = None) -> InspectSandboxConnection:
            raise NotImplementedError


ExecResult = InspectExecResult
OutputLimitExceededError = InspectOutputLimitExceededError
SandboxConnection = InspectSandboxConnection
SandboxEnvironment = InspectSandboxEnvironment
SandboxEnvironmentConfigType = InspectSandboxEnvironmentConfigType
SandboxEnvironmentLimits = InspectSandboxEnvironmentLimits
sandboxenv = inspect_sandboxenv


def load_codewire_sandbox_cls() -> Any:
    """Import ``codewire.Sandbox`` lazily so unit tests can inject a mock class."""
    from codewire import Sandbox

    return Sandbox


def is_not_found_error(exc: BaseException) -> bool:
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
    return "destroy" in text or "destruct" in text or "delet" in text


def is_permission_denied_error(exc: BaseException) -> bool:
    if getattr(exc, "status", None) == 403:
        return True
    try:
        from codewire.errors import PermissionDeniedError
    except ImportError:
        return False
    return isinstance(exc, PermissionDeniedError)


def is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    if getattr(exc, "status", None) == 504 or getattr(exc, "reason", None) == "TIMEOUT":
        return True
    try:
        from codewire.errors import TimeoutError as CodewireTimeoutError
    except ImportError:
        return False
    return isinstance(exc, CodewireTimeoutError)
