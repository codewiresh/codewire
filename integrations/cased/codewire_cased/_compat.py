"""Compatibility shims for optional Cased ``sandboxes`` and ``codewire`` imports.

When ``cased-sandboxes`` (module ``sandboxes``) is installed, ``CodewireProvider``
subclasses ``sandboxes.providers.base.SandboxProvider`` directly and returns its
native ``Sandbox``, ``SandboxConfig``, ``ExecutionResult``, and ``SandboxState``
types. When ``sandboxes`` is not installed (for example during offline repository
unit tests), lightweight protocol-equivalent types are used instead.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

try:
    from sandboxes.exceptions import (
        ProviderError as CasedProviderError,
        SandboxNotFoundError as CasedSandboxNotFoundError,
    )
    from sandboxes.providers.base import (
        ExecutionResult as CasedExecutionResult,
        Sandbox as CasedSandbox,
        SandboxConfig as CasedSandboxConfig,
        SandboxProvider as CasedSandboxProvider,
        SandboxState as CasedSandboxState,
    )

    CASED_INSTALLED = True
except ImportError:
    CASED_INSTALLED = False

    class CasedProviderError(RuntimeError):  # type: ignore[no-redef]
        """Fallback error matching ``sandboxes.exceptions.ProviderError``."""

    class CasedSandboxNotFoundError(CasedProviderError):  # type: ignore[no-redef]
        """Fallback error matching ``sandboxes.exceptions.SandboxNotFoundError``."""

    class CasedSandboxState(str, Enum):  # type: ignore[no-redef]
        """Fallback enum matching ``sandboxes.providers.base.SandboxState``."""

        CREATING = "creating"
        RUNNING = "running"
        STOPPING = "stopping"
        STOPPED = "stopped"
        ERROR = "error"
        TERMINATED = "terminated"

    @dataclass
    class CasedSandboxConfig:  # type: ignore[no-redef]
        """Fallback config matching ``sandboxes.providers.base.SandboxConfig``."""

        image: str | None = None
        labels: dict[str, str] = field(default_factory=dict)
        env_vars: dict[str, str] = field(default_factory=dict)
        timeout_seconds: int | None = None
        memory_mb: int | None = None
        cpu_cores: float | None = None
        disk_gb: int | None = None
        working_dir: str | None = None
        provider_config: dict[str, Any] = field(default_factory=dict)

    @dataclass
    class CasedSandbox:  # type: ignore[no-redef]
        """Fallback sandbox descriptor matching ``sandboxes.providers.base.Sandbox``."""

        id: str
        provider: str
        state: CasedSandboxState
        labels: dict[str, str] = field(default_factory=dict)
        metadata: dict[str, Any] = field(default_factory=dict)
        created_at: datetime | None = None

    @dataclass
    class CasedExecutionResult:  # type: ignore[no-redef]
        """Fallback execution result matching ``sandboxes.providers.base.ExecutionResult``."""

        exit_code: int
        stdout: str = ""
        stderr: str = ""
        duration_ms: int | None = None
        truncated: bool = False

    class CasedSandboxProvider(ABC):  # type: ignore[no-redef]
        """Fallback abstract base matching ``sandboxes.providers.base.SandboxProvider``."""

        name: str = ""

        @abstractmethod
        async def create_sandbox(
            self, config: CasedSandboxConfig | None = None, **kwargs: Any
        ) -> CasedSandbox:
            raise NotImplementedError

        @abstractmethod
        async def get_sandbox(self, sandbox_id: str) -> CasedSandbox | None:
            raise NotImplementedError

        @abstractmethod
        async def list_sandboxes(
            self, labels: Mapping[str, str] | None = None
        ) -> list[CasedSandbox]:
            raise NotImplementedError

        @abstractmethod
        async def execute_command(
            self,
            sandbox_id: str,
            command: str | Sequence[str],
            timeout: int | float | None = None,
            env_vars: Mapping[str, str] | None = None,
            cwd: str | None = None,
        ) -> CasedExecutionResult:
            raise NotImplementedError

        @abstractmethod
        async def destroy_sandbox(self, sandbox_id: str) -> bool:
            raise NotImplementedError

        async def stream_execution(
            self,
            sandbox_id: str,
            command: str | Sequence[str],
            timeout: int | float | None = None,
            env_vars: Mapping[str, str] | None = None,
            cwd: str | None = None,
        ) -> AsyncIterator[str]:
            result = await self.execute_command(
                sandbox_id,
                command,
                timeout=timeout,
                env_vars=env_vars,
                cwd=cwd,
            )
            if result.stdout:
                yield result.stdout
            if result.stderr:
                yield result.stderr

        async def upload_file(
            self, sandbox_id: str, local_path: str | Path, sandbox_path: str
        ) -> bool:
            raise NotImplementedError

        async def download_file(
            self, sandbox_id: str, sandbox_path: str, local_path: str | Path
        ) -> bool:
            raise NotImplementedError


ProviderError = CasedProviderError
SandboxNotFoundError = CasedSandboxNotFoundError
SandboxState = CasedSandboxState
SandboxConfig = CasedSandboxConfig
Sandbox = CasedSandbox
ExecutionResult = CasedExecutionResult
SandboxProvider = CasedSandboxProvider


def load_codewire_sandbox_cls() -> Any:
    """Import ``codewire.Sandbox`` lazily so offline tests can inject a mock class."""
    from codewire import Sandbox as CodewireSandbox

    return CodewireSandbox


def is_not_found_error(exc: BaseException) -> bool:
    """Return True when ``exc`` represents a Codewire 404 / NotFoundError."""
    if getattr(exc, "status", None) == 404:
        return True
    try:
        from codewire.errors import NotFoundError
    except ImportError:
        return False
    return isinstance(exc, NotFoundError)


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
