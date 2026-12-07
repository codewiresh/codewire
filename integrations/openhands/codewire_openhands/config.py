"""Configuration resolution for the OpenHands Codewire remote sandbox runtime."""

from __future__ import annotations

import math
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from codewire_openhands._security import (
    validate_env_vars,
    validate_port,
    validate_user,
    validate_working_directory,
)

RuntimeMode = Literal["action_server", "bridge"]
PauseMode = Literal["suspend", "stop"]

VALID_RUNTIME_MODES = frozenset({"action_server", "bridge"})
VALID_PAUSE_MODES = frozenset({"suspend", "stop"})
VALID_PORT_ACCESS = frozenset({"public", "org_members", "creator"})

DEFAULT_WORKING_DIR = "/workspace"
DEFAULT_ACTION_SERVER_PORT = 60000
DEFAULT_VSCODE_PORT = 60001
DEFAULT_PORT_ACCESS = "org_members"
DEFAULT_WAIT_TIMEOUT = 300.0
DEFAULT_ALIVE_TIMEOUT = 120.0
DEFAULT_ALIVE_POLL_INTERVAL = 0.5

_UNSAFE_NAME_CHARS = re.compile(r"[^a-zA-Z0-9-]+")
_MAX_SANDBOX_NAME_LEN = 63


def _env_str(environ: Mapping[str, str], name: str) -> str | None:
    value = environ.get(name, "").strip()
    return value or None


def _env_bool(environ: Mapping[str, str], name: str) -> bool | None:
    raw = _env_str(environ, name)
    if raw is None:
        return None
    lowered = raw.lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean value, got {raw!r}")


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


def _env_ports(environ: Mapping[str, str], name: str) -> tuple[int, ...]:
    raw = _env_str(environ, name)
    if raw is None:
        return ()
    ports: list[int] = []
    for item in raw.split(","):
        piece = item.strip()
        if not piece:
            continue
        try:
            port_num = int(piece)
        except ValueError as exc:
            raise ValueError(f"{name} contains non-integer port {piece!r}") from exc
        ports.append(validate_port(port_num, field=name))
    return tuple(ports)


def _sanitize_sandbox_name(sid: str) -> str:
    """Build a DNS-safe Codewire sandbox name from an OpenHands session ID."""
    raw = f"openhands-{sid}".lower()
    cleaned = _UNSAFE_NAME_CHARS.sub("-", raw).strip("-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    if not cleaned:
        cleaned = "openhands-session"
    return cleaned[:_MAX_SANDBOX_NAME_LEN].rstrip("-") or "openhands-session"


def _validate_positive_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field_name} must be a positive integer, got {value!r}")
    return value


def _validate_positive_float(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{field_name} must be a positive number, got {value!r}")
    return float(value)


@dataclass(frozen=True)
class CodewireRuntimeLimits:
    """Size and recursion limits enforced across exec, file, and archive operations."""

    max_exec_output_bytes: int = 10 * 1024 * 1024
    max_read_file_bytes: int = 10 * 1024 * 1024
    max_write_file_bytes: int = 16 * 1024 * 1024
    max_download_total_bytes: int = 100 * 1024 * 1024
    max_download_files: int = 5_000
    max_dir_depth: int = 64
    max_http_response_bytes: int = 32 * 1024 * 1024
    truncate_exec_output: bool = True

    def __post_init__(self) -> None:
        _validate_positive_int(self.max_exec_output_bytes, "max_exec_output_bytes")
        _validate_positive_int(self.max_read_file_bytes, "max_read_file_bytes")
        _validate_positive_int(self.max_write_file_bytes, "max_write_file_bytes")
        _validate_positive_int(self.max_download_total_bytes, "max_download_total_bytes")
        _validate_positive_int(self.max_download_files, "max_download_files")
        _validate_positive_int(self.max_dir_depth, "max_dir_depth")
        _validate_positive_int(self.max_http_response_bytes, "max_http_response_bytes")


@dataclass(frozen=True)
class CodewireRuntimeConfig:
    """Resolved provisioning and execution settings for ``CodewireRuntime``."""

    sid: str = "default"
    mode: RuntimeMode = "action_server"
    pause_mode: PauseMode = "suspend"
    image: str | None = None
    preset: str | None = None
    preset_id: str | None = None
    snapshot: str | None = None
    sandbox_id: str | None = None
    name: str | None = None
    working_directory: str = DEFAULT_WORKING_DIR
    username: str | None = None
    user_id: int | None = None
    action_execution_server_port: int = DEFAULT_ACTION_SERVER_PORT
    action_execution_server_cmd: tuple[str, ...] | None = None
    vscode_port: int | None = None
    app_ports: tuple[int, ...] = ()
    port_access: str = DEFAULT_PORT_ACCESS
    env: dict[str, str] = field(default_factory=dict)
    resources: dict[str, Any] | None = None
    labels: dict[str, str] = field(default_factory=dict)
    network_policy: str | None = None
    isolation_tier: str | None = None
    visibility: str | None = None
    profile: str | None = None
    network: str | None = None
    timeout: int | None = None
    wait_timeout: float = DEFAULT_WAIT_TIMEOUT
    alive_timeout: float = DEFAULT_ALIVE_TIMEOUT
    alive_poll_interval: float = DEFAULT_ALIVE_POLL_INTERVAL
    keep_runtime_alive: bool = False
    restrict_paths_to_workspace: bool = False
    limits: CodewireRuntimeLimits = field(default_factory=CodewireRuntimeLimits)
    api_key: str | None = field(default=None, repr=False)
    organization_id: str | None = None
    api_url: str | None = None

    def __repr__(self) -> str:
        # Redact credentials if a config object is logged or formatted in errors.
        redacted_key = "***" if self.api_key else None
        return (
            f"CodewireRuntimeConfig(sid={self.sid!r}, mode={self.mode!r}, "
            f"image={self.image!r}, preset={self.preset!r}, snapshot={self.snapshot!r}, "
            f"sandbox_id={self.sandbox_id!r}, working_directory={self.working_directory!r}, "
            f"port_access={self.port_access!r}, api_key={redacted_key!r})"
        )

    @classmethod
    def resolve(
        cls,
        *,
        openhands_config: Any = None,
        sid: str = "default",
        mode: RuntimeMode | None = None,
        pause_mode: PauseMode | None = None,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        snapshot: str | None = None,
        sandbox_id: str | None = None,
        name: str | None = None,
        working_directory: str | None = None,
        username: str | None = None,
        user_id: int | None = None,
        action_execution_server_port: int | None = None,
        action_execution_server_cmd: Sequence[str] | None = None,
        vscode_port: int | None = None,
        enable_vscode: bool | None = None,
        app_ports: Sequence[int] | None = None,
        port_access: str | None = None,
        env: Mapping[str, str] | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        profile: str | None = None,
        network: str | None = None,
        timeout: int | None = None,
        wait_timeout: float | None = None,
        alive_timeout: float | None = None,
        alive_poll_interval: float | None = None,
        keep_runtime_alive: bool | None = None,
        restrict_paths_to_workspace: bool | None = None,
        limits: CodewireRuntimeLimits | None = None,
        api_key: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        attach_to_existing: bool = False,
        environ: Mapping[str, str] | None = None,
    ) -> CodewireRuntimeConfig:
        env_map = os.environ if environ is None else environ
        sandbox_cfg = getattr(openhands_config, "sandbox", None) if openhands_config is not None else None

        resolved_mode_raw = (mode or _env_str(env_map, "CODEWIRE_OPENHANDS_MODE") or "action_server").strip().lower()
        if resolved_mode_raw not in VALID_RUNTIME_MODES:
            raise ValueError(
                f"Invalid mode {resolved_mode_raw!r}; expected one of {sorted(VALID_RUNTIME_MODES)}"
            )
        resolved_mode: RuntimeMode = resolved_mode_raw  # type: ignore[assignment]

        resolved_pause_raw = (
            pause_mode or _env_str(env_map, "CODEWIRE_OPENHANDS_PAUSE_MODE") or "suspend"
        ).strip().lower()
        if resolved_pause_raw not in VALID_PAUSE_MODES:
            raise ValueError(
                f"Invalid pause_mode {resolved_pause_raw!r}; expected one of {sorted(VALID_PAUSE_MODES)}"
            )
        resolved_pause_mode: PauseMode = resolved_pause_raw  # type: ignore[assignment]

        oh_runtime_image = getattr(sandbox_cfg, "runtime_container_image", None) if sandbox_cfg is not None else None
        oh_base_image = getattr(sandbox_cfg, "base_container_image", None) if sandbox_cfg is not None else None
        resolved_image = image or oh_runtime_image or oh_base_image or _env_str(env_map, "CODEWIRE_OPENHANDS_IMAGE")
        resolved_preset = preset or _env_str(env_map, "CODEWIRE_OPENHANDS_PRESET")
        resolved_preset_id = preset_id or _env_str(env_map, "CODEWIRE_OPENHANDS_PRESET_ID")
        if resolved_preset and resolved_preset_id:
            raise ValueError("Set either preset or preset_id, not both")

        resolved_snapshot = snapshot or _env_str(env_map, "CODEWIRE_OPENHANDS_SNAPSHOT")
        resolved_sandbox_id = sandbox_id or _env_str(env_map, "CODEWIRE_OPENHANDS_SANDBOX_ID")

        if not attach_to_existing and not resolved_sandbox_id:
            if not any((resolved_image, resolved_preset, resolved_preset_id, resolved_snapshot)):
                raise ValueError(
                    "CodewireRuntime requires one of: image (or config.sandbox.runtime_container_image / "
                    "base_container_image), preset, preset_id, or snapshot "
                    "(or CODEWIRE_OPENHANDS_IMAGE / CODEWIRE_OPENHANDS_PRESET / CODEWIRE_OPENHANDS_SNAPSHOT)."
                )

        oh_workdir = (
            getattr(openhands_config, "workspace_mount_path_in_sandbox", None)
            if openhands_config is not None
            else None
        )
        resolved_workdir = validate_working_directory(
            working_directory
            or oh_workdir
            or _env_str(env_map, "CODEWIRE_OPENHANDS_WORKING_DIR")
            or DEFAULT_WORKING_DIR
        )

        resolved_username = username or _env_str(env_map, "CODEWIRE_OPENHANDS_USERNAME")
        if resolved_username is not None:
            resolved_username = validate_user(resolved_username)

        oh_user_id = getattr(sandbox_cfg, "user_id", None) if sandbox_cfg is not None else None
        resolved_user_id = user_id if user_id is not None else oh_user_id
        if resolved_user_id is not None:
            if isinstance(resolved_user_id, bool) or not isinstance(resolved_user_id, int) or resolved_user_id < 0:
                raise ValueError(f"user_id must be a non-negative integer, got {resolved_user_id!r}")

        resolved_server_port = validate_port(
            action_execution_server_port
            if action_execution_server_port is not None
            else (_env_positive_int(env_map, "CODEWIRE_OPENHANDS_ACTION_SERVER_PORT") or DEFAULT_ACTION_SERVER_PORT),
            field="action_execution_server_port",
        )

        resolved_cmd: tuple[str, ...] | None = None
        if action_execution_server_cmd is not None:
            if isinstance(action_execution_server_cmd, (str, bytes)):
                raise TypeError("action_execution_server_cmd must be a sequence of argv strings, not str/bytes")
            parts = list(action_execution_server_cmd)
            if not parts or not all(isinstance(p, str) and p and "\x00" not in p for p in parts):
                raise ValueError("action_execution_server_cmd must contain non-empty strings without NUL bytes")
            resolved_cmd = tuple(parts)

        env_enable_vscode = _env_bool(env_map, "CODEWIRE_OPENHANDS_ENABLE_VSCODE")
        env_vscode_port = _env_positive_int(env_map, "CODEWIRE_OPENHANDS_VSCODE_PORT")
        resolved_vscode_port: int | None
        if vscode_port is not None:
            resolved_vscode_port = validate_port(vscode_port, field="vscode_port")
        elif enable_vscode is True or env_enable_vscode is True:
            resolved_vscode_port = validate_port(
                env_vscode_port or DEFAULT_VSCODE_PORT,
                field="vscode_port",
            )
        elif enable_vscode is False or env_enable_vscode is False:
            resolved_vscode_port = None
        elif env_vscode_port is not None:
            resolved_vscode_port = validate_port(env_vscode_port, field="vscode_port")
        else:
            resolved_vscode_port = None

        if app_ports is not None:
            resolved_app_ports = tuple(validate_port(p, field="app_ports") for p in app_ports)
        else:
            resolved_app_ports = _env_ports(env_map, "CODEWIRE_OPENHANDS_APP_PORTS")

        resolved_port_access = (
            port_access or _env_str(env_map, "CODEWIRE_OPENHANDS_PORT_ACCESS") or DEFAULT_PORT_ACCESS
        ).strip().lower()
        if resolved_port_access not in VALID_PORT_ACCESS:
            raise ValueError(
                f"Invalid port_access {resolved_port_access!r}; expected one of {sorted(VALID_PORT_ACCESS)}"
            )

        oh_timeout = getattr(sandbox_cfg, "timeout", None) if sandbox_cfg is not None else None
        resolved_timeout = (
            timeout
            if timeout is not None
            else (
                oh_timeout
                if isinstance(oh_timeout, int) and not isinstance(oh_timeout, bool) and oh_timeout > 0
                else _env_positive_int(env_map, "CODEWIRE_OPENHANDS_TIMEOUT")
            )
        )
        if resolved_timeout is not None:
            _validate_positive_int(resolved_timeout, "timeout")

        resolved_wait_timeout = _validate_positive_float(
            wait_timeout
            if wait_timeout is not None
            else (_env_positive_float(env_map, "CODEWIRE_OPENHANDS_WAIT_TIMEOUT") or DEFAULT_WAIT_TIMEOUT),
            "wait_timeout",
        )
        resolved_alive_timeout = _validate_positive_float(
            alive_timeout
            if alive_timeout is not None
            else (_env_positive_float(env_map, "CODEWIRE_OPENHANDS_ALIVE_TIMEOUT") or DEFAULT_ALIVE_TIMEOUT),
            "alive_timeout",
        )
        resolved_alive_poll = _validate_positive_float(
            alive_poll_interval
            if alive_poll_interval is not None
            else (_env_positive_float(env_map, "CODEWIRE_OPENHANDS_ALIVE_POLL_INTERVAL") or DEFAULT_ALIVE_POLL_INTERVAL),
            "alive_poll_interval",
        )

        oh_keep_alive = getattr(sandbox_cfg, "keep_runtime_alive", None) if sandbox_cfg is not None else None
        env_keep_alive = _env_bool(env_map, "CODEWIRE_OPENHANDS_KEEP_ALIVE")
        if keep_runtime_alive is not None:
            resolved_keep_alive = bool(keep_runtime_alive)
        elif oh_keep_alive is not None:
            resolved_keep_alive = bool(oh_keep_alive)
        elif env_keep_alive is not None:
            resolved_keep_alive = env_keep_alive
        else:
            resolved_keep_alive = False

        env_restrict = _env_bool(env_map, "CODEWIRE_OPENHANDS_RESTRICT_PATHS")
        resolved_restrict = (
            bool(restrict_paths_to_workspace)
            if restrict_paths_to_workspace is not None
            else (env_restrict if env_restrict is not None else False)
        )

        merged_env: dict[str, str] = {}
        oh_startup_env = getattr(sandbox_cfg, "runtime_startup_env_vars", None) if sandbox_cfg is not None else None
        if isinstance(oh_startup_env, Mapping):
            merged_env.update(validate_env_vars(oh_startup_env))
        if env:
            merged_env.update(validate_env_vars(env))

        merged_labels: dict[str, str] = {
            "integration": "openhands",
            "openhands.sid": str(sid),
            "openhands.mode": resolved_mode,
        }
        if labels:
            merged_labels.update({str(k): str(v) for k, v in labels.items()})

        resolved_resources = _extract_resources(sandbox_cfg, resources)

        return cls(
            sid=str(sid),
            mode=resolved_mode,
            pause_mode=resolved_pause_mode,
            image=resolved_image,
            preset=resolved_preset,
            preset_id=resolved_preset_id,
            snapshot=resolved_snapshot,
            sandbox_id=resolved_sandbox_id,
            name=name or _sanitize_sandbox_name(str(sid)),
            working_directory=resolved_workdir,
            username=resolved_username,
            user_id=resolved_user_id,
            action_execution_server_port=resolved_server_port,
            action_execution_server_cmd=resolved_cmd,
            vscode_port=resolved_vscode_port,
            app_ports=resolved_app_ports,
            port_access=resolved_port_access,
            env=merged_env,
            resources=resolved_resources,
            labels=merged_labels,
            network_policy=network_policy or _env_str(env_map, "CODEWIRE_OPENHANDS_NETWORK_POLICY"),
            isolation_tier=isolation_tier or _env_str(env_map, "CODEWIRE_OPENHANDS_ISOLATION_TIER"),
            visibility=visibility or _env_str(env_map, "CODEWIRE_OPENHANDS_VISIBILITY"),
            profile=profile or _env_str(env_map, "CODEWIRE_OPENHANDS_PROFILE"),
            network=network or _env_str(env_map, "CODEWIRE_OPENHANDS_NETWORK"),
            timeout=resolved_timeout,
            wait_timeout=resolved_wait_timeout,
            alive_timeout=resolved_alive_timeout,
            alive_poll_interval=resolved_alive_poll,
            keep_runtime_alive=resolved_keep_alive,
            restrict_paths_to_workspace=resolved_restrict,
            limits=limits or CodewireRuntimeLimits(),
            api_key=api_key,
            organization_id=organization_id,
            api_url=api_url,
        )

    def to_sandbox_create_kwargs(self) -> dict[str, Any]:
        """Convert this config into keyword arguments for ``codewire.Sandbox.create``."""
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


def _extract_resources(
    sandbox_cfg: Any,
    explicit: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    resources: dict[str, Any] = {}
    if sandbox_cfg is not None:
        factor = getattr(sandbox_cfg, "remote_runtime_resource_factor", None)
        if factor is not None:
            if isinstance(factor, bool) or not isinstance(factor, (int, float)) or not math.isfinite(factor) or factor <= 0:
                raise ValueError(f"remote_runtime_resource_factor must be positive, got {factor!r}")
            resources["cpu"] = max(1, int(math.ceil(2 * factor)))
            resources["memory_mib"] = max(1024, int(math.ceil(4096 * factor)))
    if explicit:
        for key, value in explicit.items():
            if value is not None:
                resources[key] = value
    return resources or None
