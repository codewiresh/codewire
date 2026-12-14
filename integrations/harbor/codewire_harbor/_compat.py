"""Compatibility shims for optional Harbor and Codewire runtime imports.

When ``harbor`` is installed, ``CodewireEnvironment`` directly subclasses
``harbor.environments.base.BaseEnvironment`` and returns Harbor's native
``ExecResult`` and ``EnvironmentCapabilities`` types. When ``harbor`` is not
installed (for example during offline repository unit tests), lightweight
protocol-equivalent types are used instead.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from harbor.environments.base import BaseEnvironment as HarborBaseEnvironment
    from harbor.environments.base import ExecResult as HarborExecResult

    HARBOR_INSTALLED = True
except ImportError:
    HARBOR_INSTALLED = False

    @dataclass
    class HarborExecResult:  # type: ignore[no-redef]
        """Fallback command result matching ``harbor.environments.base.ExecResult``."""

        stdout: str | None = None
        stderr: str | None = None
        return_code: int = 0

    class HarborBaseEnvironment(ABC):  # type: ignore[no-redef]
        """Fallback base class matching ``harbor.environments.base.BaseEnvironment``."""

        def __init__(
            self,
            environment_dir: Path,
            environment_name: str,
            session_id: str,
            trial_paths: Any,
            task_env_config: Any,
            logger: logging.Logger | None = None,
            **kwargs: Any,
        ) -> None:
            self.environment_dir = Path(environment_dir)
            self.environment_name = environment_name
            self.session_id = session_id
            self.trial_paths = trial_paths
            self.task_env_config = task_env_config
            self.logger = logger or logging.getLogger(__name__)
            self._validate_definition()

        @staticmethod
        @abstractmethod
        def type() -> str:
            raise NotImplementedError

        @property
        @abstractmethod
        def is_mounted(self) -> bool:
            raise NotImplementedError

        @property
        @abstractmethod
        def supports_mounts(self) -> bool:
            raise NotImplementedError

        @abstractmethod
        def _validate_definition(self) -> None:
            raise NotImplementedError

        @abstractmethod
        async def start(self, force_build: bool = False) -> None:
            raise NotImplementedError

        @abstractmethod
        async def stop(self, delete: bool = True) -> None:
            raise NotImplementedError

        @abstractmethod
        async def exec(
            self,
            command: str,
            cwd: str | None = None,
            env: dict[str, str] | None = None,
            timeout_sec: int | None = None,
        ) -> HarborExecResult:
            raise NotImplementedError

        @abstractmethod
        async def upload_file(self, source_path: Path | str, target_path: str) -> None:
            raise NotImplementedError

        @abstractmethod
        async def upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
            raise NotImplementedError

        @abstractmethod
        async def download_file(self, source_path: str, target_path: Path | str) -> None:
            raise NotImplementedError

        @abstractmethod
        async def download_dir(self, source_dir: str, target_dir: Path | str) -> None:
            raise NotImplementedError


try:
    from harbor.environments.capabilities import (
        EnvironmentCapabilities as HarborEnvironmentCapabilities,
    )
except ImportError:

    @dataclass(frozen=True)
    class HarborEnvironmentCapabilities:  # type: ignore[no-redef]
        """Fallback capabilities matching ``harbor.environments.capabilities``."""

        gpus: bool = False
        tpus: bool = False
        disable_internet: bool = True


BaseEnvironment = HarborBaseEnvironment
ExecResult = HarborExecResult
EnvironmentCapabilities = HarborEnvironmentCapabilities


def load_codewire_sandbox_cls() -> Any:
    """Import ``codewire.Sandbox`` lazily so tests can inject a mock class."""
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


def is_idempotent_delete_error(exc: BaseException) -> bool:
    """Return True for 404 (already gone) or 409 (destroying in progress)."""
    if getattr(exc, "status", None) == 409:
        return True
    return is_not_found_error(exc)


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
