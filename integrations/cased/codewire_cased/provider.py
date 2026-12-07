"""Cased ``sandboxes`` provider backed by Codewire cloud sandboxes."""

from __future__ import annotations

import asyncio
import os
import posixpath
import shlex
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from codewire_cased._compat import (
    ExecutionResult,
    ProviderError,
    Sandbox,
    SandboxConfig,
    SandboxNotFoundError,
    SandboxProvider,
    SandboxState,
    is_not_found_error,
    is_permission_denied_error,
    is_timeout_error,
    load_codewire_sandbox_cls,
)
from codewire_cased.config import (
    CodewireProviderConfig,
    validate_positive_int,
    validate_positive_number,
    validate_working_directory,
)

# Stay comfortably under Codewire FileService.WriteFiles limits (1,000 files / 16 MiB).
_WRITE_MANY_MAX_FILES = 500
_WRITE_MANY_MAX_BYTES = 12 * 1024 * 1024

_PROVIDER_LABEL_KEY = "sandboxes.provider"
_PROVIDER_LABEL_VALUE = "codewire"

_STATE_MAP: dict[str, SandboxState] = {
    "creating": SandboxState.CREATING,
    "starting": SandboxState.CREATING,
    "provisioning": SandboxState.CREATING,
    "running": SandboxState.RUNNING,
    "ready": SandboxState.RUNNING,
    "stopping": SandboxState.STOPPING,
    "stopped": SandboxState.STOPPED,
    "error": SandboxState.ERROR,
    "failed": SandboxState.ERROR,
    "deleted": SandboxState.TERMINATED,
    "terminated": SandboxState.TERMINATED,
}


def _map_state(raw_state: Any) -> SandboxState:
    if isinstance(raw_state, SandboxState):
        return raw_state
    key = str(raw_state or "").strip().lower()
    return _STATE_MAP.get(key, SandboxState.RUNNING if key == "" else SandboxState.ERROR)


def _validate_sandbox_id(sandbox_id: str) -> str:
    if not isinstance(sandbox_id, str) or not sandbox_id.strip() or "\x00" in sandbox_id:
        raise ValueError(f"Invalid sandbox_id: {sandbox_id!r}")
    return sandbox_id.strip()


def _validate_user(user: str) -> str:
    if (
        not isinstance(user, str)
        or not user.strip()
        or user.startswith("-")
        or any(ch in user for ch in ("\x00", "\n", "\r"))
    ):
        raise ValueError(f"Invalid sandbox execution user: {user!r}")
    return user


def _resolve_remote_path(working_directory: str, path: str) -> str:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("sandbox_path must be a non-empty string")
    if "\x00" in path:
        raise ValueError("sandbox_path must not contain NUL bytes")
    if posixpath.isabs(path):
        return posixpath.normpath(path)
    return posixpath.normpath(posixpath.join(working_directory, path))


def _validate_safe_entry_name(name: str) -> str:
    if not name or name in {".", ".."} or "/" in name or "\\" in name or "\x00" in name:
        raise ValueError(f"Unsafe remote entry name refused during download: {name!r}")
    return name


def _join_remote_path(base: str, rel_posix: str) -> str:
    clean_base = base.rstrip("/") or "/"
    clean_rel = rel_posix.lstrip("/")
    if not clean_rel or clean_rel == ".":
        return clean_base
    return posixpath.join(clean_base, clean_rel)


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def _cap_output_pair(stdout: str, stderr: str, max_bytes: int) -> tuple[str, str, bool]:
    stdout_bytes = stdout.encode("utf-8", errors="replace")
    stderr_bytes = stderr.encode("utf-8", errors="replace")
    if len(stdout_bytes) + len(stderr_bytes) <= max_bytes:
        return stdout, stderr, False
    if len(stdout_bytes) >= max_bytes:
        capped_out = stdout_bytes[:max_bytes].decode("utf-8", errors="ignore")
        return capped_out, "", True
    remaining = max_bytes - len(stdout_bytes)
    capped_err = stderr_bytes[:remaining].decode("utf-8", errors="ignore")
    return stdout, capped_err, True


def _close_handle(handle: Any) -> None:
    close = getattr(handle, "close", None)
    if callable(close):
        close()


def _to_cased_sandbox(handle: Any) -> Sandbox:
    labels = dict(getattr(handle, "labels", {}) or {})
    metadata: dict[str, Any] = {}
    name = getattr(handle, "name", None)
    if name:
        metadata["name"] = name
    org_id = getattr(handle, "org_id", None)
    if org_id:
        metadata["org_id"] = org_id
    return Sandbox(
        id=str(handle.id),
        provider=_PROVIDER_LABEL_VALUE,
        state=_map_state(getattr(handle, "state", "running")),
        labels=labels,
        metadata=metadata,
    )


class CodewireProvider(SandboxProvider):
    """Cased ``sandboxes`` provider implementation backed by Codewire VMs.

    Blocking calls into ``codewire.Sandbox`` are offloaded via
    ``asyncio.to_thread`` so callers can orchestrate concurrent sandboxes without
    stalling the event loop.
    """

    name = "codewire"

    def __init__(
        self,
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
        client: Any | None = None,
        sandbox_cls: Any | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self._config = CodewireProviderConfig.resolve(
            image=image,
            preset=preset,
            preset_id=preset_id,
            snapshot=snapshot,
            working_directory=working_directory,
            timeout=timeout,
            wait_timeout=wait_timeout,
            network_policy=network_policy,
            isolation_tier=isolation_tier,
            visibility=visibility,
            profile=profile,
            network=network,
            default_env=default_env,
            default_labels=default_labels,
            resources=resources,
            api_key=api_key,
            organization_id=organization_id,
            api_url=api_url,
            max_output_bytes=max_output_bytes,
            max_file_bytes=max_file_bytes,
            environ=environ,
        )
        self._client = client
        self._sandbox_cls = sandbox_cls
        self._handles: dict[str, Any] = {}
        self._workdirs: dict[str, str] = {}

    @property
    def config(self) -> CodewireProviderConfig:
        """Resolved Codewire defaults for this provider."""
        return self._config

    def _get_sandbox_cls(self) -> Any:
        return self._sandbox_cls if self._sandbox_cls is not None else load_codewire_sandbox_cls()

    def _base_client_kwargs(self) -> dict[str, Any]:
        kwargs = self._config.client_kwargs()
        if self._client is not None:
            kwargs["client"] = self._client
        return kwargs

    def _build_create_kwargs(
        self, config: SandboxConfig | None, overrides: Mapping[str, Any]
    ) -> tuple[dict[str, Any], str]:
        pconf = dict(getattr(config, "provider_config", None) or {}) if config is not None else {}
        pconf.update(overrides)

        image = pconf.get("image")
        if image is None and config is not None:
            image = getattr(config, "image", None)
        if image is None:
            image = self._config.image

        preset = pconf.get("preset", self._config.preset)
        preset_id = pconf.get("preset_id", self._config.preset_id)
        if preset is not None and preset_id is not None:
            raise ValueError("Set either preset or preset_id, not both")

        snapshot = pconf.get("snapshot", self._config.snapshot)
        raw_workdir = (
            pconf.get("working_directory")
            or (getattr(config, "working_dir", None) if config is not None else None)
            or self._config.working_directory
        )
        workdir = validate_working_directory(raw_workdir)

        labels = dict(self._config.default_labels)
        if config is not None and getattr(config, "labels", None):
            labels.update(dict(config.labels))
        if isinstance(pconf.get("labels"), Mapping):
            labels.update(dict(pconf["labels"]))
        labels.setdefault(_PROVIDER_LABEL_KEY, _PROVIDER_LABEL_VALUE)

        env = dict(self._config.default_env)
        if config is not None and getattr(config, "env_vars", None):
            env.update(dict(config.env_vars))
        if isinstance(pconf.get("env"), Mapping):
            env.update(dict(pconf["env"]))

        resources: dict[str, Any] = dict(self._config.resources or {})
        if config is not None:
            cpu_cores = getattr(config, "cpu_cores", None)
            if cpu_cores is not None:
                resources["cpu"] = validate_positive_number(cpu_cores, "cpu_cores")
            memory_mb = getattr(config, "memory_mb", None)
            if memory_mb is not None:
                resources["memory_mib"] = validate_positive_int(memory_mb, "memory_mb")
            disk_gb = getattr(config, "disk_gb", None)
            if disk_gb is not None:
                resources["disk_gib"] = validate_positive_int(disk_gb, "disk_gb")
        if isinstance(pconf.get("resources"), Mapping):
            resources.update(dict(pconf["resources"]))

        timeout = pconf.get("timeout")
        if timeout is None and config is not None:
            timeout = getattr(config, "timeout_seconds", None)
        if timeout is None:
            timeout = self._config.timeout
        if timeout is not None:
            timeout = validate_positive_int(timeout, "timeout")

        wait_timeout = pconf.get("wait_timeout", self._config.wait_timeout)
        if wait_timeout is not None:
            wait_timeout = validate_positive_number(wait_timeout, "wait_timeout")

        kwargs: dict[str, Any] = {
            **self._base_client_kwargs(),
            "working_directory": workdir,
            "labels": labels,
        }
        if image is not None:
            kwargs["image"] = image
        if preset is not None:
            kwargs["preset"] = preset
        if preset_id is not None:
            kwargs["preset_id"] = preset_id
        if snapshot is not None:
            kwargs["snapshot"] = snapshot
        if env:
            kwargs["env"] = env
        if resources:
            kwargs["resources"] = resources
        if timeout is not None:
            kwargs["timeout"] = timeout
        if wait_timeout is not None:
            kwargs["wait_timeout"] = wait_timeout

        for opt in ("name", "network_policy", "isolation_tier", "visibility", "profile", "network"):
            val = pconf.get(opt, getattr(self._config, opt, None))
            if val is not None:
                kwargs[opt] = val

        return kwargs, workdir

    async def _resolve_handle(self, sandbox_id: str) -> tuple[Any, bool]:
        """Return ``(handle, owned_temporarily)`` for ``sandbox_id``."""
        sid = _validate_sandbox_id(sandbox_id)
        cached = self._handles.get(sid)
        if cached is not None:
            return cached, False

        sandbox_cls = self._get_sandbox_cls()
        client_kwargs = self._base_client_kwargs()

        def _get() -> Any:
            return sandbox_cls.get(sid, **client_kwargs)

        try:
            handle = await asyncio.to_thread(_get)
        except Exception as exc:
            if is_not_found_error(exc):
                raise SandboxNotFoundError(f"Codewire sandbox not found: {sid}") from exc
            if is_permission_denied_error(exc):
                raise PermissionError(str(exc)) from exc
            raise
        return handle, True

    async def create_sandbox(
        self, config: SandboxConfig | None = None, **kwargs: Any
    ) -> Sandbox:
        """Provision a Codewire sandbox and wait until it is running."""
        setup_files = kwargs.pop("setup_files", None)
        create_kwargs, workdir = self._build_create_kwargs(config, kwargs)
        sandbox_cls = self._get_sandbox_cls()

        handle = await asyncio.to_thread(sandbox_cls.create, **create_kwargs)
        try:
            if setup_files:
                entries: list[tuple[str, bytes]] = []
                for path, content in setup_files.items():
                    resolved = _resolve_remote_path(workdir, path)
                    raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
                    if len(raw) > self._config.max_file_bytes:
                        raise ValueError(
                            f"Setup file {path!r} exceeds max_file_bytes ({self._config.max_file_bytes})"
                        )
                    entries.append((resolved, raw))
                await asyncio.to_thread(handle.files.write_many, entries)
        except BaseException:
            # Partial-init cleanup: never leak a newly created VM when post-create setup fails.
            def _rollback() -> None:
                try:
                    handle.delete()
                except Exception as cleanup_exc:
                    if not is_not_found_error(cleanup_exc):
                        pass
                finally:
                    _close_handle(handle)

            await asyncio.to_thread(_rollback)
            raise

        sid = str(handle.id)
        self._handles[sid] = handle
        self._workdirs[sid] = workdir
        return _to_cased_sandbox(handle)

    async def get_sandbox(self, sandbox_id: str) -> Sandbox | None:
        """Fetch sandbox metadata by ID, returning ``None`` when not found."""
        sid = _validate_sandbox_id(sandbox_id)
        sandbox_cls = self._get_sandbox_cls()
        client_kwargs = self._base_client_kwargs()

        def _get() -> Sandbox | None:
            try:
                handle = sandbox_cls.get(sid, **client_kwargs)
            except Exception as exc:
                if is_not_found_error(exc):
                    return None
                raise
            try:
                return _to_cased_sandbox(handle)
            finally:
                _close_handle(handle)

        return await asyncio.to_thread(_get)

    async def list_sandboxes(
        self, labels: Mapping[str, str] | None = None
    ) -> list[Sandbox]:
        """List Codewire sandboxes, optionally filtered by labels."""
        sandbox_cls = self._get_sandbox_cls()
        client_kwargs = self._base_client_kwargs()
        query_labels = dict(labels) if labels is not None else None

        def _list() -> list[Sandbox]:
            handles = sandbox_cls.list(labels=query_labels, **client_kwargs)
            try:
                return [_to_cased_sandbox(h) for h in handles]
            finally:
                for h in handles:
                    _close_handle(h)

        return await asyncio.to_thread(_list)

    async def find_sandbox(self, labels: Mapping[str, str]) -> Sandbox | None:
        """Return the first running sandbox matching ``labels``, or ``None``."""
        matches = await self.list_sandboxes(labels=labels)
        for sbx in matches:
            if sbx.state == SandboxState.RUNNING:
                return sbx
        return matches[0] if matches else None

    async def get_or_create_sandbox(self, config: SandboxConfig) -> Sandbox:
        """Reuse an existing running sandbox matching ``config.labels`` or create one."""
        if config.labels:
            existing = await self.find_sandbox(config.labels)
            if existing is not None and existing.state == SandboxState.RUNNING:
                return existing
        return await self.create_sandbox(config)

    async def execute_command(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        timeout: int | float | None = None,
        env_vars: Mapping[str, str] | None = None,
        cwd: str | None = None,
        user: str | None = None,
    ) -> ExecutionResult:
        """Execute a command inside ``sandbox_id`` with safe arg/user handling and output caps."""
        if isinstance(command, str):
            if not command.strip():
                raise ValueError("command must be a non-empty string")
            if "\x00" in command:
                raise ValueError("command must not contain NUL bytes")
            normalized: str | list[str] = command
        elif isinstance(command, Sequence) and not isinstance(command, (bytes, bytearray)):
            parts = list(command)
            if not parts or not all(isinstance(p, str) for p in parts) or not parts[0]:
                raise ValueError("command must be a non-empty sequence of strings")
            if any("\x00" in p for p in parts):
                raise ValueError("command arguments must not contain NUL bytes")
            normalized = parts
        else:
            raise TypeError("command must be a str or sequence of str")

        if timeout is not None:
            timeout = validate_positive_number(timeout, "timeout")

        handle, temp = await self._resolve_handle(sandbox_id)
        workdir = self._workdirs.get(str(handle.id), self._config.working_directory)
        resolved_cwd = _resolve_remote_path(workdir, cwd) if cwd is not None else workdir

        effective_cmd: str | list[str]
        if user is not None:
            safe_user = _validate_user(user)
            shell_str = normalized if isinstance(normalized, str) else shlex.join(normalized)
            effective_cmd = ["su", "-s", "/bin/sh", safe_user, "-c", shell_str]
        else:
            effective_cmd = normalized

        started = time.monotonic()

        def _run() -> Any:
            try:
                return handle.commands.run(
                    effective_cmd,
                    cwd=resolved_cwd,
                    env=dict(env_vars) if env_vars is not None else None,
                    timeout=timeout,
                )
            except Exception as exc:
                if is_timeout_error(exc):
                    raise TimeoutError(str(exc)) from exc
                if is_permission_denied_error(exc):
                    raise PermissionError(str(exc)) from exc
                if is_not_found_error(exc):
                    raise SandboxNotFoundError(str(exc)) from exc
                raise
            finally:
                if temp:
                    _close_handle(handle)

        result = await asyncio.to_thread(_run)
        duration_ms = int((time.monotonic() - started) * 1000)
        stdout, stderr, truncated = _cap_output_pair(
            result.stdout, result.stderr, self._config.max_output_bytes
        )
        return ExecutionResult(
            exit_code=result.exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            truncated=truncated,
        )

    async def stream_execution(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        timeout: int | float | None = None,
        env_vars: Mapping[str, str] | None = None,
        cwd: str | None = None,
    ) -> AsyncIterator[str]:
        """Stream decoded stdout/stderr chunks from a running command with bounded output."""
        if isinstance(command, str):
            if not command.strip() or "\x00" in command:
                raise ValueError("command must be a non-empty string without NUL bytes")
        elif isinstance(command, Sequence) and not isinstance(command, (bytes, bytearray)):
            parts = list(command)
            if not parts or not all(isinstance(p, str) for p in parts) or not parts[0]:
                raise ValueError("command must be a non-empty sequence of strings")
            if any("\x00" in p for p in parts):
                raise ValueError("command arguments must not contain NUL bytes")
        else:
            raise TypeError("command must be a str or sequence of str")

        if timeout is not None:
            timeout = validate_positive_number(timeout, "timeout")

        handle, temp = await self._resolve_handle(sandbox_id)
        workdir = self._workdirs.get(str(handle.id), self._config.working_directory)
        resolved_cwd = _resolve_remote_path(workdir, cwd) if cwd is not None else workdir
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()
        emitted_bytes = 0
        max_bytes = self._config.max_output_bytes

        def _push_chunk(chunk: str) -> None:
            nonlocal emitted_bytes
            if not chunk or emitted_bytes >= max_bytes:
                return
            remaining = max_bytes - emitted_bytes
            trimmed, _ = _truncate_utf8(chunk, remaining)
            if trimmed:
                emitted_bytes += len(trimmed.encode("utf-8", errors="replace"))
                loop.call_soon_threadsafe(queue.put_nowait, ("chunk", trimmed))

        def _worker() -> None:
            try:
                handle.commands.run(
                    command,
                    cwd=resolved_cwd,
                    env=dict(env_vars) if env_vars is not None else None,
                    timeout=timeout,
                    on_stdout=_push_chunk,
                    on_stderr=_push_chunk,
                )
            except BaseException as exc:
                if is_timeout_error(exc):
                    exc = TimeoutError(str(exc))
                elif is_permission_denied_error(exc):
                    exc = PermissionError(str(exc))
                elif is_not_found_error(exc):
                    exc = SandboxNotFoundError(str(exc))
                loop.call_soon_threadsafe(queue.put_nowait, ("error", exc))
            else:
                loop.call_soon_threadsafe(queue.put_nowait, ("done", None))
            finally:
                if temp:
                    _close_handle(handle)

        worker_task = asyncio.create_task(asyncio.to_thread(_worker))
        try:
            while True:
                kind, payload = await queue.get()
                if kind == "chunk":
                    yield payload
                elif kind == "error":
                    raise payload
                else:
                    break
        finally:
            await worker_task

    async def upload_file(
        self,
        sandbox_id: str,
        local_path: str | Path,
        sandbox_path: str,
        *,
        local_root: str | Path | None = None,
    ) -> bool:
        """Upload one local file into the sandbox, enforcing size and symlink guards."""
        handle, temp = await self._resolve_handle(sandbox_id)
        workdir = self._workdirs.get(str(handle.id), self._config.working_directory)
        remote_path = _resolve_remote_path(workdir, sandbox_path)
        src = Path(local_path)
        max_file_bytes = self._config.max_file_bytes

        def _upload() -> bool:
            try:
                if not src.exists():
                    raise FileNotFoundError(f"Local file does not exist: {src}")
                if src.is_dir():
                    raise IsADirectoryError(f"Expected a file, got directory: {src}")
                if local_root is not None:
                    resolved_root = Path(local_root).resolve()
                    resolved_src = src.resolve()
                    try:
                        resolved_src.relative_to(resolved_root)
                    except ValueError as exc:
                        raise ValueError(
                            f"Refusing local file outside local_root: {src}"
                        ) from exc
                size = src.stat().st_size
                if size > max_file_bytes:
                    raise ValueError(
                        f"File {src} ({size} bytes) exceeds max_file_bytes ({max_file_bytes})"
                    )
                handle.files.write(remote_path, src.read_bytes())
                return True
            finally:
                if temp:
                    _close_handle(handle)

        return await asyncio.to_thread(_upload)

    async def download_file(
        self,
        sandbox_id: str,
        sandbox_path: str,
        local_path: str | Path,
        *,
        local_root: str | Path | None = None,
    ) -> bool:
        """Download one remote file from the sandbox, refusing symlinks and oversized files."""
        handle, temp = await self._resolve_handle(sandbox_id)
        workdir = self._workdirs.get(str(handle.id), self._config.working_directory)
        remote_path = _resolve_remote_path(workdir, sandbox_path)
        dst = Path(local_path)
        max_file_bytes = self._config.max_file_bytes

        def _download() -> bool:
            try:
                if local_root is not None:
                    resolved_root = Path(local_root).resolve()
                    resolved_dst = dst.resolve()
                    try:
                        resolved_dst.relative_to(resolved_root)
                    except ValueError as exc:
                        raise ValueError(
                            f"Refusing download path escaping local_root: {dst}"
                        ) from exc

                try:
                    entry = handle.files.stat(remote_path)
                except Exception as exc:
                    if is_not_found_error(exc):
                        raise FileNotFoundError(remote_path) from exc
                    raise
                if entry.get("is_symlink"):
                    raise ValueError(f"Refusing to download remote symlink: {remote_path}")
                if entry.get("is_dir"):
                    raise IsADirectoryError(remote_path)
                size = entry.get("size")
                if isinstance(size, int) and size > max_file_bytes:
                    raise ValueError(
                        f"Remote file {remote_path} ({size} bytes) exceeds max_file_bytes ({max_file_bytes})"
                    )

                data = handle.files.read_bytes(remote_path)
                if len(data) > max_file_bytes:
                    raise ValueError(
                        f"Remote file {remote_path} ({len(data)} bytes) exceeds max_file_bytes ({max_file_bytes})"
                    )
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
                return True
            finally:
                if temp:
                    _close_handle(handle)

        return await asyncio.to_thread(_download)

    async def upload_dir(
        self, sandbox_id: str, source_dir: str | Path, target_dir: str
    ) -> None:
        """Recursively upload a local directory, refusing symlinks escaping ``source_dir``."""
        handle, temp = await self._resolve_handle(sandbox_id)
        workdir = self._workdirs.get(str(handle.id), self._config.working_directory)
        remote_root = _resolve_remote_path(workdir, target_dir)
        root = Path(source_dir)
        max_file_bytes = self._config.max_file_bytes

        def _upload_tree() -> None:
            try:
                if not root.exists():
                    raise FileNotFoundError(f"Local directory does not exist: {root}")
                if not root.is_dir():
                    raise NotADirectoryError(f"Expected a directory, got: {root}")

                resolved_root = root.resolve()
                handle.files.make_dir(remote_root)

                batch: list[tuple[str, bytes]] = []
                batch_bytes = 0

                def flush() -> None:
                    nonlocal batch, batch_bytes
                    if batch:
                        handle.files.write_many(batch)
                        batch = []
                        batch_bytes = 0

                for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                    current = Path(dirpath)
                    rel_dir = current.relative_to(root)

                    safe_dirs: list[str] = []
                    for dirname in sorted(dirnames):
                        candidate = current / dirname
                        if candidate.is_symlink():
                            try:
                                candidate.resolve().relative_to(resolved_root)
                            except ValueError as exc:
                                raise ValueError(
                                    f"Refusing symlink escaping source_dir: {candidate}"
                                ) from exc
                            continue
                        safe_dirs.append(dirname)
                    dirnames[:] = safe_dirs

                    if not filenames and not dirnames and rel_dir != Path("."):
                        handle.files.make_dir(_join_remote_path(remote_root, rel_dir.as_posix()))

                    for filename in sorted(filenames):
                        local_file = current / filename
                        if local_file.is_symlink():
                            try:
                                local_file.resolve().relative_to(resolved_root)
                            except ValueError as exc:
                                raise ValueError(
                                    f"Refusing symlink escaping source_dir: {local_file}"
                                ) from exc

                        size = local_file.stat().st_size
                        if size > max_file_bytes:
                            raise ValueError(
                                f"File {local_file} ({size} bytes) exceeds max_file_bytes ({max_file_bytes})"
                            )
                        data = local_file.read_bytes()
                        remote_file = _join_remote_path(
                            remote_root, (rel_dir / filename).as_posix()
                        )
                        if len(data) > _WRITE_MANY_MAX_BYTES:
                            flush()
                            handle.files.write(remote_file, data)
                            continue
                        if len(batch) >= _WRITE_MANY_MAX_FILES or (
                            batch and batch_bytes + len(data) > _WRITE_MANY_MAX_BYTES
                        ):
                            flush()
                        batch.append((remote_file, data))
                        batch_bytes += len(data)

                flush()
            finally:
                if temp:
                    _close_handle(handle)

        await asyncio.to_thread(_upload_tree)

    async def download_dir(
        self, sandbox_id: str, source_dir: str, target_dir: str | Path
    ) -> None:
        """Recursively download a remote directory, skipping symlinks and refusing traversal."""
        handle, temp = await self._resolve_handle(sandbox_id)
        workdir = self._workdirs.get(str(handle.id), self._config.working_directory)
        remote_root = _resolve_remote_path(workdir, source_dir)
        local_root = Path(target_dir)
        max_file_bytes = self._config.max_file_bytes

        def _download_tree() -> None:
            try:
                local_root.mkdir(parents=True, exist_ok=True)
                resolved_local = local_root.resolve()
                stack: list[tuple[str, Path]] = [(remote_root, local_root)]

                while stack:
                    cur_remote, cur_local = stack.pop()
                    for entry in handle.files.list(cur_remote):
                        if entry.get("is_symlink"):
                            continue
                        entry_name = _validate_safe_entry_name(str(entry.get("name", "")))
                        child_remote = _join_remote_path(cur_remote, entry_name)
                        child_local = cur_local / entry_name
                        try:
                            child_local.resolve().relative_to(resolved_local)
                        except ValueError as exc:
                            raise ValueError(
                                f"Refusing path escaping target_dir during download: {entry_name!r}"
                            ) from exc

                        if entry.get("is_dir"):
                            child_local.mkdir(parents=True, exist_ok=True)
                            stack.append((child_remote, child_local))
                        else:
                            size = entry.get("size")
                            if isinstance(size, int) and size > max_file_bytes:
                                raise ValueError(
                                    f"Remote file {child_remote} exceeds max_file_bytes ({max_file_bytes})"
                                )
                            data = handle.files.read_bytes(child_remote)
                            if len(data) > max_file_bytes:
                                raise ValueError(
                                    f"Remote file {child_remote} exceeds max_file_bytes ({max_file_bytes})"
                                )
                            child_local.parent.mkdir(parents=True, exist_ok=True)
                            child_local.write_bytes(data)
            finally:
                if temp:
                    _close_handle(handle)

        await asyncio.to_thread(_download_tree)

    async def destroy_sandbox(self, sandbox_id: str) -> bool:
        """Delete ``sandbox_id`` idempotently and release any cached transport handle."""
        sid = _validate_sandbox_id(sandbox_id)
        cached = self._handles.pop(sid, None)
        self._workdirs.pop(sid, None)

        if cached is not None:
            def _delete_cached() -> bool:
                try:
                    try:
                        cached.delete()
                        return True
                    except Exception as exc:
                        if is_not_found_error(exc):
                            return False
                        raise
                finally:
                    _close_handle(cached)

            return await asyncio.to_thread(_delete_cached)

        sandbox_cls = self._get_sandbox_cls()
        client_kwargs = self._base_client_kwargs()

        def _delete_remote() -> bool:
            try:
                handle = sandbox_cls.get(sid, **client_kwargs)
            except Exception as exc:
                if is_not_found_error(exc):
                    return False
                raise
            try:
                try:
                    handle.delete()
                    return True
                except Exception as exc:
                    if is_not_found_error(exc):
                        return False
                    raise
            finally:
                _close_handle(handle)

        return await asyncio.to_thread(_delete_remote)

    async def snapshot_sandbox(self, sandbox_id: str, name: str | None = None) -> Any:
        """Capture a hosted Codewire disk snapshot for ``sandbox_id``."""
        handle, temp = await self._resolve_handle(sandbox_id)

        def _snap() -> Any:
            try:
                return handle.snapshot(name)
            finally:
                if temp:
                    _close_handle(handle)

        return await asyncio.to_thread(_snap)

    async def get_preview_url(
        self, sandbox_id: str, port: int, *, access: str | None = None
    ) -> str:
        """Expose (if needed) and return the Codewire preview URL for ``port``."""
        valid_port = validate_positive_int(port, "port")
        if valid_port > 65535:
            raise ValueError(f"port must be between 1 and 65535, got {port!r}")
        handle, temp = await self._resolve_handle(sandbox_id)

        def _url() -> str:
            try:
                return str(handle.ports.url(valid_port, access=access))
            finally:
                if temp:
                    _close_handle(handle)

        return await asyncio.to_thread(_url)

    async def close(self) -> None:
        """Close all cached sandbox transport handles held by this provider."""
        handles = list(self._handles.values())
        self._handles.clear()
        self._workdirs.clear()

        def _close_all() -> None:
            for handle in handles:
                _close_handle(handle)

        await asyncio.to_thread(_close_all)
