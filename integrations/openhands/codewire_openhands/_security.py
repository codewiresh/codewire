"""Security validation and resource-capping helpers for Codewire OpenHands runtime."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlparse

_SAFE_USER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SAFE_PLUGIN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SAFE_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CONTROL_CHARS = ("\x00", "\n", "\r")


def validate_working_directory(working_directory: str) -> str:
    """Validate and normalize a POSIX working directory inside the sandbox."""
    if not isinstance(working_directory, str) or not working_directory.strip():
        raise ValueError("working_directory must be a non-empty string")
    if any(ch in working_directory for ch in _CONTROL_CHARS) or "\\" in working_directory:
        raise ValueError(f"Invalid working_directory: {working_directory!r}")
    if not posixpath.isabs(working_directory):
        raise ValueError(f"working_directory must be an absolute POSIX path: {working_directory!r}")
    return posixpath.normpath(working_directory)


def resolve_sandbox_path(
    working_directory: str,
    path: str,
    *,
    restrict_to_workspace: bool = False,
) -> str:
    """Resolve a guest POSIX path, blocking control chars and optional workspace escape."""
    base = validate_working_directory(working_directory)
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    if any(ch in path for ch in _CONTROL_CHARS):
        raise ValueError(f"Invalid sandbox path: {path!r}")
    if "\\" in path:
        raise ValueError(f"Backslashes are not allowed in sandbox POSIX paths: {path!r}")

    if posixpath.isabs(path):
        resolved = posixpath.normpath(path)
    else:
        resolved = posixpath.normpath(posixpath.join(base, path))

    if restrict_to_workspace:
        if base == "/":
            return resolved
        if resolved != base and not resolved.startswith(base + "/"):
            raise ValueError(
                f"Path escapes sandbox working directory {base!r}: {path!r} -> {resolved!r}"
            )
    return resolved


def validate_entry_name(name: str) -> str:
    """Reject traversal, separator, and control characters in remote directory entry names."""
    if (
        not isinstance(name, str)
        or not name
        or name in {".", ".."}
        or "/" in name
        or "\\" in name
        or any(ch in name for ch in _CONTROL_CHARS)
    ):
        raise ValueError(f"Unsafe remote entry name refused: {name!r}")
    return name


def join_remote_path(base: str, rel_posix: str) -> str:
    """Join a normalized POSIX base path with a relative POSIX path."""
    clean_base = base.rstrip("/") or "/"
    clean_rel = rel_posix.lstrip("/")
    if not clean_rel or clean_rel == ".":
        return clean_base
    return posixpath.join(clean_base, clean_rel)


def validate_user(user: str) -> str:
    """Validate a POSIX username or numeric UID to prevent flag/shell injection."""
    if not isinstance(user, str) or not _SAFE_USER_RE.match(user):
        raise ValueError(f"Invalid sandbox execution user: {user!r}")
    return user


def validate_plugin_name(name: str) -> str:
    """Validate an OpenHands runtime plugin name so it cannot inject CLI flags."""
    if not isinstance(name, str) or not _SAFE_PLUGIN_RE.match(name):
        raise ValueError(f"Invalid OpenHands plugin name: {name!r}")
    return name


def validate_env_vars(env: Mapping[str, str]) -> dict[str, str]:
    """Validate environment variable names and coerce values safely."""
    out: dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or not _SAFE_ENV_KEY_RE.match(key):
            raise ValueError(f"Invalid environment variable name: {key!r}")
        if not isinstance(value, str):
            value = str(value)
        if "\x00" in value:
            raise ValueError(f"Environment variable {key!r} must not contain NUL bytes")
        out[key] = value
    return out


def validate_port(port: int, field: str = "port") -> int:
    """Validate a TCP port number in [1, 65535]."""
    if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError(f"{field} must be an integer between 1 and 65535, got {port!r}")
    return port


def validate_http_url(url: str) -> str:
    """Allow only http:// or https:// URLs with a non-empty host."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")
    if any(ch in url for ch in _CONTROL_CHARS):
        raise ValueError(f"URL contains control characters: {url!r}")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Expected http(s) URL with host, got {url!r}")
    return url.rstrip("/")


def ensure_local_subpath_safe(root: Path, candidate: Path) -> Path:
    """Ensure ``candidate`` resolves inside ``root``."""
    resolved_root = root.resolve()
    resolved_candidate = candidate.resolve()
    try:
        resolved_candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"Refusing path escaping root {resolved_root}: {candidate}") from exc
    return resolved_candidate


def truncate_utf8(
    text: str,
    max_bytes: int,
    *,
    marker: str = "\n... [output truncated]",
) -> tuple[str, bool]:
    """Cap UTF-8 text to ``max_bytes`` bytes, returning ``(text, was_truncated)``."""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    marker_bytes = marker.encode("utf-8")
    if max_bytes <= len(marker_bytes):
        return encoded[:max_bytes].decode("utf-8", errors="ignore"), True
    budget = max_bytes - len(marker_bytes)
    prefix = encoded[:budget].decode("utf-8", errors="ignore")
    return prefix + marker, True
