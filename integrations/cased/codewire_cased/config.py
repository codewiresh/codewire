"""Configuration resolution and validation for the Cased Codewire provider."""

from __future__ import annotations

import math
import os
import posixpath
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

DEFAULT_WORKING_DIRECTORY = "/workspace"
DEFAULT_MAX_OUTPUT_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB


def _env_str(environ: Mapping[str, str], name: str) -> str | None:
    value = environ.get(name, "").strip()
    return value or None


def _env_positive_int(environ: Mapping[str, str], name: str) -> int | None:
    raw = _env_str(environ, name)
    if raw is None:
        return None
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}") from exc
    if parsed <= 0:
        raise ValueError(f"{name} must be a positive integer, got {parsed}")
    return parsed


def _env_positive_float(environ: Mapping[str, str], name: str) -> float | None:
    raw = _env_str(environ, name)
    if raw is None:
        return None
    try:
        parsed = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number, got {raw!r}") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise ValueError(f"{name} must be a positive number, got {parsed}")
    return parsed


def validate_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field_name} must be a positive integer, got {value!r}")
    return value


def validate_positive_number(value: Any, field_name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{field_name} must be a positive number, got {value!r}")
    return float(value)


def validate_working_directory(path: str) -> str:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("working_directory must be a non-empty string")
    if "\x00" in path:
        raise ValueError("working_directory must not contain NUL bytes")
    if not posixpath.isabs(path):
        raise ValueError(f"working_directory must be an absolute POSIX path, got {path!r}")
    return posixpath.normpath(path)


@dataclass(frozen=True)
class CodewireProviderConfig:
    """Resolved defaults for ``CodewireProvider``."""

    image: str | None = None
    preset: str | None = None
    preset_id: str | None = None
    snapshot: str | None = None
    working_directory: str = DEFAULT_WORKING_DIRECTORY
    timeout: int | None = None
    wait_timeout: float | None = None
    network_policy: str | None = None
    isolation_tier: str | None = None
    visibility: str | None = None
    profile: str | None = None
    network: str | None = None
    default_env: dict[str, str] = field(default_factory=dict)
    default_labels: dict[str, str] = field(default_factory=dict)
    resources: dict[str, Any] | None = None
    api_key: str | None = None
    organization_id: str | None = None
    api_url: str | None = None
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES

    @classmethod
    def resolve(
        cls,
        *,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        snapshot: str | None = None,
        working_directory: str | None = None,
        timeout: int | None = None,
        wait_timeout: float | None = None,
        network_policy: str | None = None,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        profile: str | None = None,
        network: str | None = None,
        default_env: Mapping[str, str] | None = None,
        default_labels: Mapping[str, str] | None = None,
        resources: Mapping[str, Any] | None = None,
        api_key: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        max_output_bytes: int | None = None,
        max_file_bytes: int | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> CodewireProviderConfig:
        env_map = os.environ if environ is None else environ

        resolved_image = image if image is not None else _env_str(env_map, "CODEWIRE_CASED_IMAGE")
        resolved_preset = preset if preset is not None else _env_str(env_map, "CODEWIRE_CASED_PRESET")
        resolved_preset_id = (
            preset_id if preset_id is not None else _env_str(env_map, "CODEWIRE_CASED_PRESET_ID")
        )
        if resolved_preset is not None and resolved_preset_id is not None:
            raise ValueError("Set either preset or preset_id, not both")

        resolved_snapshot = (
            snapshot if snapshot is not None else _env_str(env_map, "CODEWIRE_CASED_SNAPSHOT")
        )
        raw_workdir = (
            working_directory
            if working_directory is not None
            else (_env_str(env_map, "CODEWIRE_CASED_WORKDIR") or DEFAULT_WORKING_DIRECTORY)
        )
        resolved_workdir = validate_working_directory(raw_workdir)

        resolved_timeout = (
            validate_positive_int(timeout, "timeout")
            if timeout is not None
            else _env_positive_int(env_map, "CODEWIRE_CASED_TIMEOUT")
        )
        resolved_wait_timeout = (
            validate_positive_number(wait_timeout, "wait_timeout")
            if wait_timeout is not None
            else _env_positive_float(env_map, "CODEWIRE_CASED_WAIT_TIMEOUT")
        )
        resolved_max_output = (
            validate_positive_int(max_output_bytes, "max_output_bytes")
            if max_output_bytes is not None
            else (
                _env_positive_int(env_map, "CODEWIRE_CASED_MAX_OUTPUT_BYTES")
                or DEFAULT_MAX_OUTPUT_BYTES
            )
        )
        resolved_max_file = (
            validate_positive_int(max_file_bytes, "max_file_bytes")
            if max_file_bytes is not None
            else (
                _env_positive_int(env_map, "CODEWIRE_CASED_MAX_FILE_BYTES")
                or DEFAULT_MAX_FILE_BYTES
            )
        )

        return cls(
            image=resolved_image,
            preset=resolved_preset,
            preset_id=resolved_preset_id,
            snapshot=resolved_snapshot,
            working_directory=resolved_workdir,
            timeout=resolved_timeout,
            wait_timeout=resolved_wait_timeout,
            network_policy=(
                network_policy
                if network_policy is not None
                else _env_str(env_map, "CODEWIRE_CASED_NETWORK_POLICY")
            ),
            isolation_tier=(
                isolation_tier
                if isolation_tier is not None
                else _env_str(env_map, "CODEWIRE_CASED_ISOLATION_TIER")
            ),
            visibility=(
                visibility
                if visibility is not None
                else _env_str(env_map, "CODEWIRE_CASED_VISIBILITY")
            ),
            profile=(
                profile if profile is not None else _env_str(env_map, "CODEWIRE_CASED_PROFILE")
            ),
            network=(
                network if network is not None else _env_str(env_map, "CODEWIRE_CASED_NETWORK")
            ),
            default_env=dict(default_env) if default_env else {},
            default_labels=dict(default_labels) if default_labels else {},
            resources=dict(resources) if resources else None,
            api_key=api_key,
            organization_id=organization_id,
            api_url=api_url,
            max_output_bytes=resolved_max_output,
            max_file_bytes=resolved_max_file,
        )

    def client_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {}
        if self.api_key is not None:
            kwargs["api_key"] = self.api_key
        if self.organization_id is not None:
            kwargs["organization_id"] = self.organization_id
        if self.api_url is not None:
            kwargs["api_url"] = self.api_url
        return kwargs
