"""Configuration models and parsing for the Inspect AI Codewire sandbox provider."""

from __future__ import annotations

import json
import math
import os
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

_TEMPLATE_VAR = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_UNSAFE_NAME_CHARS = re.compile(r"[^a-zA-Z0-9-]+")
_MAX_SANDBOX_NAME_LEN = 63
_DEFAULT_CONCURRENCY = 16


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


def _interpolate_string(value: str | None, metadata: Mapping[str, Any]) -> str | None:
    if value is None or not metadata:
        return value

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in metadata and metadata[key] is not None:
            return str(metadata[key])
        return match.group(0)

    return _TEMPLATE_VAR.sub(_replace, value)


def _sanitize_name(value: str, fallback: str = "inspect") -> str:
    cleaned = _UNSAFE_NAME_CHARS.sub("-", value.lower()).strip("-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    return cleaned[:_MAX_SANDBOX_NAME_LEN].rstrip("-") or fallback


def _validate_positive_int(value: int | None, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field_name} must be a positive integer, got {value!r}")
    return value


def _validate_positive_float(value: float | None, field_name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{field_name} must be a positive number, got {value!r}")
    return float(value)


def _load_config_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Codewire Inspect config file not found: {path}")
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        parsed = json.loads(text)
    elif suffix in {".yaml", ".yml"}:
        try:
            import yaml
        except ImportError as exc:
            raise RuntimeError(
                "PyYAML is required to load YAML Codewire sandbox configs "
                f"({path}); install pyyaml or use a JSON config file."
            ) from exc
        parsed = yaml.safe_load(text)
    else:
        raise ValueError(
            f"Unsupported Codewire sandbox config extension {path.suffix!r}; "
            "expected .yaml, .yml, or .json"
        )
    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise ValueError(f"Codewire sandbox config file {path} must contain a mapping")
    return parsed


def _freeze_value(value: Any) -> Any:
    """Convert nested mappings/sequences into hashable tuples for ``__hash__``."""
    if isinstance(value, Mapping):
        return tuple(sorted((str(k), _freeze_value(v)) for k, v in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze_value(item) for item in value)
    return value


@dataclass(frozen=True)
class CodewireServiceConfig:
    """Configuration for a single Codewire sandbox service inside an Inspect sample."""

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

    def __post_init__(self) -> None:
        if self.preset and self.preset_id:
            raise ValueError("Set either preset or preset_id, not both")
        _validate_positive_int(self.timeout, "timeout")
        _validate_positive_float(self.wait_timeout, "wait_timeout")
        if not self.working_directory or not self.working_directory.startswith("/"):
            raise ValueError(
                f"working_directory must be an absolute path, got {self.working_directory!r}"
            )

    def __hash__(self) -> int:
        return hash(
            (
                self.image,
                self.preset,
                self.preset_id,
                self.snapshot,
                self.name,
                self.working_directory,
                _freeze_value(self.env),
                _freeze_value(self.resources),
                _freeze_value(self.labels),
                self.network_policy,
                self.isolation_tier,
                self.visibility,
                self.profile,
                self.network,
                self.timeout,
                self.wait_timeout,
                self.api_key,
                self.organization_id,
                self.api_url,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def model_dump(self) -> dict[str, Any]:
        """Serialize to a plain dict for Inspect AI config persistence."""
        return self.to_dict()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CodewireServiceConfig:
        resources_raw = data.get("resources")
        resources: dict[str, Any] | None = None
        if resources_raw is not None:
            if not isinstance(resources_raw, Mapping):
                raise ValueError("resources must be a mapping")
            resources = dict(resources_raw)

        env_raw = data.get("env")
        env: dict[str, str] = {}
        if env_raw is not None:
            if not isinstance(env_raw, Mapping):
                raise ValueError("env must be a mapping")
            env = {str(k): str(v) for k, v in env_raw.items()}

        labels_raw = data.get("labels")
        labels: dict[str, str] = {}
        if labels_raw is not None:
            if not isinstance(labels_raw, Mapping):
                raise ValueError("labels must be a mapping")
            labels = {str(k): str(v) for k, v in labels_raw.items()}

        return cls(
            image=data.get("image"),
            preset=data.get("preset"),
            preset_id=data.get("preset_id"),
            snapshot=data.get("snapshot"),
            name=data.get("name"),
            working_directory=str(data.get("working_directory", "/workspace")),
            env=env,
            resources=resources,
            labels=labels,
            network_policy=data.get("network_policy"),
            isolation_tier=data.get("isolation_tier"),
            visibility=data.get("visibility"),
            profile=data.get("profile"),
            network=data.get("network"),
            timeout=data.get("timeout"),
            wait_timeout=float(data.get("wait_timeout", 300.0)),
            api_key=data.get("api_key"),
            organization_id=data.get("organization_id"),
            api_url=data.get("api_url"),
        )

    def with_env_defaults(self, environ: Mapping[str, str] | None = None) -> CodewireServiceConfig:
        env_map = os.environ if environ is None else environ
        resolved_preset = self.preset or (
            None if self.preset_id else _env_str(env_map, "CODEWIRE_INSPECT_PRESET")
        )
        resolved_preset_id = self.preset_id or (
            None if resolved_preset else _env_str(env_map, "CODEWIRE_INSPECT_PRESET_ID")
        )
        resolved_timeout = (
            self.timeout
            if self.timeout is not None
            else _env_positive_int(env_map, "CODEWIRE_INSPECT_TIMEOUT")
        )
        resolved_wait_timeout = (
            self.wait_timeout
            if self.wait_timeout != 300.0
            else (_env_positive_float(env_map, "CODEWIRE_INSPECT_WAIT_TIMEOUT") or 300.0)
        )
        return CodewireServiceConfig(
            image=self.image or _env_str(env_map, "CODEWIRE_INSPECT_IMAGE"),
            preset=resolved_preset,
            preset_id=resolved_preset_id,
            snapshot=self.snapshot or _env_str(env_map, "CODEWIRE_INSPECT_SNAPSHOT"),
            name=self.name,
            working_directory=self.working_directory,
            env=dict(self.env),
            resources=dict(self.resources) if self.resources is not None else None,
            labels=dict(self.labels),
            network_policy=self.network_policy or _env_str(env_map, "CODEWIRE_INSPECT_NETWORK_POLICY"),
            isolation_tier=self.isolation_tier or _env_str(env_map, "CODEWIRE_INSPECT_ISOLATION_TIER"),
            visibility=self.visibility or _env_str(env_map, "CODEWIRE_INSPECT_VISIBILITY"),
            profile=self.profile or _env_str(env_map, "CODEWIRE_INSPECT_PROFILE"),
            network=self.network or _env_str(env_map, "CODEWIRE_INSPECT_NETWORK"),
            timeout=resolved_timeout,
            wait_timeout=resolved_wait_timeout,
            api_key=self.api_key,
            organization_id=self.organization_id,
            api_url=self.api_url,
        )

    def render_metadata(self, metadata: Mapping[str, Any]) -> CodewireServiceConfig:
        """Substitute ``{key}`` placeholders from Inspect sample metadata."""
        if not metadata:
            return self
        return CodewireServiceConfig(
            image=_interpolate_string(self.image, metadata),
            preset=_interpolate_string(self.preset, metadata),
            preset_id=_interpolate_string(self.preset_id, metadata),
            snapshot=_interpolate_string(self.snapshot, metadata),
            name=_interpolate_string(self.name, metadata),
            working_directory=_interpolate_string(self.working_directory, metadata) or "/workspace",
            env={k: (_interpolate_string(v, metadata) or "") for k, v in self.env.items()},
            resources=dict(self.resources) if self.resources is not None else None,
            labels={k: (_interpolate_string(v, metadata) or "") for k, v in self.labels.items()},
            network_policy=_interpolate_string(self.network_policy, metadata),
            isolation_tier=_interpolate_string(self.isolation_tier, metadata),
            visibility=_interpolate_string(self.visibility, metadata),
            profile=_interpolate_string(self.profile, metadata),
            network=_interpolate_string(self.network, metadata),
            timeout=self.timeout,
            wait_timeout=self.wait_timeout,
            api_key=self.api_key,
            organization_id=self.organization_id,
            api_url=self.api_url,
        )

    def to_sandbox_create_kwargs(
        self,
        *,
        task_name: str,
        service_name: str,
        sample_suffix: str,
    ) -> dict[str, Any]:
        """Build keyword arguments for ``codewire.Sandbox.create``."""
        sandbox_name = self.name or _sanitize_name(f"inspect-{task_name}-{service_name}-{sample_suffix}")
        labels: dict[str, str] = {
            "integration": "inspect",
            "inspect.provider": "codewire",
            "inspect.task": _sanitize_name(task_name, fallback="task"),
            "inspect.service": _sanitize_name(service_name, fallback="default"),
        }
        labels.update(self.labels)

        kwargs: dict[str, Any] = {
            "name": sandbox_name,
            "working_directory": self.working_directory,
            "labels": labels,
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


@dataclass(frozen=True)
class CodewireSandboxConfig:
    """Top-level Inspect AI sandbox configuration supporting one or more services.

    Pass either single-service fields directly (``image``, ``preset``,
    ``snapshot``, etc.) or a ``services`` mapping for multi-sandbox samples.
    """

    services: dict[str, CodewireServiceConfig] = field(default_factory=dict)

    @classmethod
    def single(cls, **kwargs: Any) -> CodewireSandboxConfig:
        """Construct a single-sandbox config under the ``default`` service name."""
        return cls(services={"default": CodewireServiceConfig(**kwargs)})

    @classmethod
    def from_input(
        cls,
        config: Any,
        *,
        environ: Mapping[str, str] | None = None,
    ) -> CodewireSandboxConfig:
        if config is None:
            return cls(services={"default": CodewireServiceConfig().with_env_defaults(environ)})

        if isinstance(config, cls):
            raw_services = config.services or {"default": CodewireServiceConfig()}
            return cls(
                services={
                    name: svc.with_env_defaults(environ)
                    for name, svc in _order_services(raw_services).items()
                }
            )

        if isinstance(config, CodewireServiceConfig):
            return cls(services={"default": config.with_env_defaults(environ)})

        if isinstance(config, (str, Path)):
            data = _load_config_file(Path(config))
            return cls.from_dict(data, environ=environ)

        if isinstance(config, Mapping):
            return cls.from_dict(config, environ=environ)

        if hasattr(config, "model_dump") and callable(config.model_dump):
            return cls.from_dict(config.model_dump(), environ=environ)

        raise TypeError(
            "Unsupported Codewire sandbox config type "
            f"{type(config).__name__}; expected None, file path, dict, or CodewireSandboxConfig"
        )

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        environ: Mapping[str, str] | None = None,
    ) -> CodewireSandboxConfig:
        if "services" in data:
            services_raw = data["services"]
            if not isinstance(services_raw, Mapping) or not services_raw:
                raise ValueError("services must be a non-empty mapping of service names to configs")
            parsed: dict[str, CodewireServiceConfig] = {}
            for service_name, service_data in services_raw.items():
                if not isinstance(service_name, str) or not service_name.strip():
                    raise ValueError("service names must be non-empty strings")
                if isinstance(service_data, CodewireServiceConfig):
                    svc = service_data
                elif isinstance(service_data, Mapping):
                    svc = CodewireServiceConfig.from_dict(service_data)
                else:
                    raise ValueError(f"service {service_name!r} config must be a mapping")
                parsed[service_name] = svc.with_env_defaults(environ)
            return cls(services=_order_services(parsed))

        single = CodewireServiceConfig.from_dict(data).with_env_defaults(environ)
        return cls(services={"default": single})

    def __hash__(self) -> int:
        return hash(tuple(self.services.items()))

    def to_dict(self) -> dict[str, Any]:
        return {"services": {name: asdict(svc) for name, svc in self.services.items()}}

    def model_dump(self) -> dict[str, Any]:
        """Serialize to a plain dict for Inspect AI config persistence."""
        return self.to_dict()


def _order_services(services: Mapping[str, CodewireServiceConfig]) -> dict[str, CodewireServiceConfig]:
    """Ensure ``default`` comes first when present (Inspect AI convention)."""
    ordered: dict[str, CodewireServiceConfig] = {}
    if "default" in services:
        ordered["default"] = services["default"]
    for name, cfg in services.items():
        if name != "default":
            ordered[name] = cfg
    return ordered


def resolve_default_concurrency(environ: Mapping[str, str] | None = None) -> int:
    env_map = os.environ if environ is None else environ
    configured = _env_positive_int(env_map, "CODEWIRE_INSPECT_CONCURRENCY")
    return configured if configured is not None else _DEFAULT_CONCURRENCY
