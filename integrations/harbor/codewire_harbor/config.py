"""Configuration resolution for Harbor Codewire environments."""

from __future__ import annotations

import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

# Codewire built-in egress policy that blocks outbound internet access except
# mediated model provider endpoints (see docs: secrets/egress.md).
DEFAULT_NO_INTERNET_POLICY = "locked"

_UNSAFE_NAME_CHARS = re.compile(r"[^a-zA-Z0-9-]+")
_MAX_SANDBOX_NAME_LEN = 63
_MIN_DISK_GIB = 10


def _validate_api_url(api_url: str) -> str:
    """Validate that a custom Codewire API URL uses HTTPS or local loopback HTTP."""
    cleaned = api_url.strip()
    parsed = urlparse(cleaned)
    host = parsed.hostname
    if parsed.scheme == "https" and host:
        return cleaned
    if parsed.scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return cleaned
    raise ValueError(
        f"Invalid api_url {api_url!r}: must use https:// "
        "(or http://localhost / http://127.0.0.1)."
    )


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


def _sanitize_sandbox_name(environment_name: str, session_id: str) -> str:
    """Build a DNS-safe sandbox name from Harbor's environment name and session ID."""
    raw = f"harbor-{environment_name}-{session_id}".lower()
    cleaned = _UNSAFE_NAME_CHARS.sub("-", raw).strip("-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    if not cleaned:
        cleaned = "harbor-trial"
    return cleaned[:_MAX_SANDBOX_NAME_LEN].rstrip("-") or "harbor-trial"


def _extract_resources(task_env_config: Any, explicit: Mapping[str, Any] | None) -> dict[str, Any] | None:
    resources: dict[str, Any] = {}

    if task_env_config is not None:
        cpus = getattr(task_env_config, "cpus", None)
        if cpus is not None:
            if isinstance(cpus, bool) or not isinstance(cpus, (int, float)) or not math.isfinite(cpus) or cpus <= 0:
                raise ValueError(f"Harbor task_env_config.cpus must be positive, got {cpus!r}")
            resources["cpu"] = cpus

        memory_mb = getattr(task_env_config, "memory_mb", None)
        if memory_mb is not None:
            if isinstance(memory_mb, bool) or not isinstance(memory_mb, int) or memory_mb <= 0:
                raise ValueError(
                    f"Harbor task_env_config.memory_mb must be a positive integer, got {memory_mb!r}"
                )
            resources["memory_mib"] = memory_mb

        storage_mb = getattr(task_env_config, "storage_mb", None)
        if storage_mb is not None:
            if isinstance(storage_mb, bool) or not isinstance(storage_mb, int) or storage_mb <= 0:
                raise ValueError(
                    f"Harbor task_env_config.storage_mb must be a positive integer, got {storage_mb!r}"
                )
            # Codewire VMs enforce a 10 GiB minimum disk size.
            resources["disk_gib"] = max(_MIN_DISK_GIB, math.ceil(storage_mb / 1024))

    if explicit:
        for key, value in explicit.items():
            if value is not None:
                resources[key] = value

    return resources or None


def _resolve_network_policy(
    task_env_config: Any,
    explicit_policy: str | None,
    no_internet_policy: str,
    environ: Mapping[str, str],
) -> str | None:
    forbids_internet = False
    if task_env_config is not None:
        network_mode = getattr(task_env_config, "network_mode", None)
        if isinstance(network_mode, str) and network_mode.strip().lower() in {
            "none",
            "no-network",
            "locked",
        }:
            forbids_internet = True
        if getattr(task_env_config, "allow_internet", None) is False:
            forbids_internet = True

    if forbids_internet:
        if explicit_policy is not None and explicit_policy != no_internet_policy:
            raise ValueError(
                f"Cannot apply network_policy={explicit_policy!r} when the task forbids "
                f"internet access; expected {no_internet_policy!r} or unset."
            )
        return no_internet_policy

    if explicit_policy is not None:
        return explicit_policy
    return _env_str(environ, "CODEWIRE_HARBOR_NETWORK_POLICY")


@dataclass(frozen=True)
class CodewireEnvironmentConfig:
    """Resolved settings used to provision a Codewire sandbox for a Harbor trial."""

    image: str | None = None
    preset: str | None = None
    preset_id: str | None = None
    snapshot: str | None = None
    name: str | None = None
    working_directory: str = "/workspace"
    env: dict[str, str] = field(default_factory=dict)
    resources: dict[str, Any] | None = None
    labels: dict[str, str] = field(default_factory=dict)
    network_policy: str | None = None
    isolation_tier: str | None = None
    visibility: str | None = None
    profile: str | None = None
    network: str | None = None
    timeout: int | None = None
    wait_timeout: float = 300.0
    api_key: str | None = None
    organization_id: str | None = None
    api_url: str | None = None

    @classmethod
    def resolve(
        cls,
        *,
        environment_name: str,
        session_id: str,
        task_env_config: Any = None,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        snapshot: str | None = None,
        name: str | None = None,
        working_directory: str | None = None,
        env: Mapping[str, str] | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        no_internet_network_policy: str | None = None,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        profile: str | None = None,
        network: str | None = None,
        timeout: int | None = None,
        wait_timeout: float | None = None,
        api_key: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> CodewireEnvironmentConfig:
        env_map = os.environ if environ is None else environ

        resolved_image = (
            image
            or (getattr(task_env_config, "docker_image", None) if task_env_config is not None else None)
            or _env_str(env_map, "CODEWIRE_HARBOR_IMAGE")
        )
        resolved_preset = preset or _env_str(env_map, "CODEWIRE_HARBOR_PRESET")
        resolved_preset_id = preset_id or _env_str(env_map, "CODEWIRE_HARBOR_PRESET_ID")
        if resolved_preset and resolved_preset_id:
            raise ValueError("Set either preset or preset_id, not both")

        resolved_snapshot = snapshot or _env_str(env_map, "CODEWIRE_HARBOR_SNAPSHOT")
        task_workdir = (
            getattr(task_env_config, "workdir", None) if task_env_config is not None else None
        )
        resolved_working_dir = (
            working_directory
            or task_workdir
            or _env_str(env_map, "CODEWIRE_HARBOR_WORKING_DIR")
            or "/workspace"
        )
        resolved_timeout = (
            timeout
            if timeout is not None
            else _env_positive_int(env_map, "CODEWIRE_HARBOR_TIMEOUT")
        )
        if resolved_timeout is not None and (
            isinstance(resolved_timeout, bool) or resolved_timeout <= 0
        ):
            raise ValueError(f"timeout must be a positive integer, got {resolved_timeout!r}")

        resolved_wait_timeout = (
            wait_timeout
            if wait_timeout is not None
            else (_env_positive_float(env_map, "CODEWIRE_HARBOR_WAIT_TIMEOUT") or 300.0)
        )
        if (
            isinstance(resolved_wait_timeout, bool)
            or not math.isfinite(resolved_wait_timeout)
            or resolved_wait_timeout <= 0
        ):
            raise ValueError(f"wait_timeout must be positive, got {resolved_wait_timeout!r}")

        no_inet = (
            no_internet_network_policy
            or _env_str(env_map, "CODEWIRE_HARBOR_NO_INTERNET_POLICY")
            or DEFAULT_NO_INTERNET_POLICY
        )
        resolved_policy = _resolve_network_policy(
            task_env_config,
            network_policy,
            no_inet,
            env_map,
        )

        merged_env: dict[str, str] = {}
        task_env_vars = getattr(task_env_config, "env", None) if task_env_config is not None else None
        if isinstance(task_env_vars, Mapping):
            merged_env.update({str(k): str(v) for k, v in task_env_vars.items()})
        if env:
            merged_env.update({str(k): str(v) for k, v in env.items()})

        merged_labels: dict[str, str] = {
            "integration": "harbor",
            "harbor.environment": str(environment_name),
            "harbor.session_id": str(session_id),
        }
        if labels:
            merged_labels.update({str(k): str(v) for k, v in labels.items()})

        resolved_resources = _extract_resources(task_env_config, resources)
        raw_api_url = api_url or _env_str(env_map, "CODEWIRE_HARBOR_API_URL")
        resolved_api_url = _validate_api_url(raw_api_url) if raw_api_url is not None else None

        return cls(
            image=resolved_image,
            preset=resolved_preset,
            preset_id=resolved_preset_id,
            snapshot=resolved_snapshot,
            name=name or _sanitize_sandbox_name(environment_name, session_id),
            working_directory=resolved_working_dir,
            env=merged_env,
            resources=resolved_resources,
            labels=merged_labels,
            network_policy=resolved_policy,
            isolation_tier=isolation_tier or _env_str(env_map, "CODEWIRE_HARBOR_ISOLATION_TIER"),
            visibility=visibility or _env_str(env_map, "CODEWIRE_HARBOR_VISIBILITY"),
            profile=profile or _env_str(env_map, "CODEWIRE_HARBOR_PROFILE"),
            network=network or _env_str(env_map, "CODEWIRE_HARBOR_NETWORK"),
            timeout=resolved_timeout,
            wait_timeout=resolved_wait_timeout,
            api_key=api_key,
            organization_id=organization_id,
            api_url=resolved_api_url,
        )

    def to_sandbox_create_kwargs(self) -> dict[str, Any]:
        """Convert this config to keyword arguments for ``codewire.Sandbox.create``."""
        kwargs: dict[str, Any] = {
            "name": self.name,
            "working_directory": self.working_directory,
            "wait": True,
            "wait_timeout": self.wait_timeout,
        }
        optional_fields: tuple[tuple[str, Any], ...] = (
            ("image", self.image),
            ("preset", self.preset),
            ("preset_id", self.preset_id),
            ("snapshot", self.snapshot),
            ("env", self.env or None),
            ("resources", self.resources),
            ("labels", self.labels or None),
            ("network_policy", self.network_policy),
            ("isolation_tier", self.isolation_tier),
            ("visibility", self.visibility),
            ("profile", self.profile),
            ("network", self.network),
            ("timeout", self.timeout),
            ("api_key", self.api_key),
            ("organization_id", self.organization_id),
            ("api_url", self.api_url),
        )
        for key, value in optional_fields:
            if value is not None:
                kwargs[key] = value
        return kwargs
