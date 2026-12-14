"""UK AISI Inspect AI ``SandboxEnvironment`` provider backed by Codewire."""

from __future__ import annotations

import asyncio
import base64
import logging
import posixpath
import shlex
import uuid
from typing import Any, Literal, overload

from inspect_codewire._compat import (
    ExecResult,
    OutputLimitExceededError,
    SandboxConnection,
    SandboxEnvironment,
    SandboxEnvironmentConfigType,
    SandboxEnvironmentLimits,
    is_destroying_error,
    is_not_found_error,
    is_permission_denied_error,
    is_timeout_error,
    load_codewire_sandbox_cls,
    sandboxenv,
)
from inspect_codewire.config import (
    CodewireSandboxConfig,
    CodewireServiceConfig,
    resolve_default_concurrency,
)

logger = logging.getLogger(__name__)


def _resolve_sandbox_path(working_directory: str, path: str) -> str:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    if posixpath.isabs(path):
        return posixpath.normpath(path)
    return posixpath.normpath(posixpath.join(working_directory, path))


def _validate_user(user: str) -> str:
    if (
        not isinstance(user, str)
        or not user.strip()
        or user.startswith("-")
        or any(ch in user for ch in ("\x00", "\n", "\r"))
    ):
        raise ValueError(f"Invalid sandbox execution user: {user!r}")
    return user


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


@sandboxenv(name="codewire")
class CodewireSandboxEnvironment(SandboxEnvironment):
    """Run Inspect AI evaluation samples in isolated Codewire cloud VMs."""

    # Test hook: tests may override ``_sandbox_cls`` on a subclass or temporarily
    # on this class to inject a mock ``codewire.Sandbox`` without network I/O.
    _sandbox_cls: Any | None = None

    def __init__(
        self,
        sandbox: Any,
        *,
        working_directory: str = "/workspace",
        service_name: str = "default",
    ) -> None:
        self._sandbox = sandbox
        self._working_directory = working_directory
        self._service_name = service_name

    @property
    def sandbox(self) -> Any:
        """Underlying ``codewire.Sandbox`` instance."""
        return self._sandbox

    @property
    def sandbox_id(self) -> str:
        """Codewire sandbox identifier."""
        return str(self._sandbox.id)

    @property
    def service_name(self) -> str:
        """Inspect AI service name (``default`` for single-sandbox tasks)."""
        return self._service_name

    @classmethod
    def config_files(cls) -> list[str]:
        return ["codewire-sandbox.yaml", "codewire-sandbox.yml", "codewire-sandbox.json"]

    @classmethod
    def config_deserialize(cls, config: dict[str, Any]) -> CodewireSandboxConfig:
        return CodewireSandboxConfig.from_dict(config)

    @classmethod
    def default_concurrency(cls) -> int | None:
        return resolve_default_concurrency()

    @classmethod
    def _get_sandbox_cls(cls) -> Any:
        return cls._sandbox_cls if cls._sandbox_cls is not None else load_codewire_sandbox_cls()

    @classmethod
    async def sample_init(
        cls,
        task_name: str,
        config: SandboxEnvironmentConfigType | None,
        metadata: dict[str, str],
    ) -> dict[str, SandboxEnvironment]:
        resolved = CodewireSandboxConfig.from_input(config)
        sandbox_cls = cls._get_sandbox_cls()
        sample_suffix = uuid.uuid4().hex[:8]

        async def _create_service(
            service_name: str,
            service_cfg: CodewireServiceConfig,
        ) -> tuple[str, CodewireSandboxEnvironment]:
            rendered = service_cfg.render_metadata(metadata)
            create_kwargs = rendered.to_sandbox_create_kwargs(
                task_name=task_name,
                service_name=service_name,
                sample_suffix=sample_suffix,
            )
            sandbox = await asyncio.to_thread(sandbox_cls.create, **create_kwargs)
            return (
                service_name,
                cls(
                    sandbox,
                    working_directory=rendered.working_directory,
                    service_name=service_name,
                ),
            )

        items = list(resolved.services.items())
        results = await asyncio.gather(
            *(_create_service(name, svc_cfg) for name, svc_cfg in items),
            return_exceptions=True,
        )

        created: dict[str, SandboxEnvironment] = {}
        first_error: BaseException | None = None
        for result in results:
            if isinstance(result, BaseException):
                if first_error is None:
                    first_error = result
            else:
                service_name, env_instance = result
                created[service_name] = env_instance

        if first_error is not None:
            if created:
                await cls.sample_cleanup(
                    task_name=task_name,
                    config=config,
                    environments=created,
                    interrupted=True,
                )
            raise first_error

        # Preserve configured ordering (with "default" first).
        return {name: created[name] for name, _ in items}

    @classmethod
    async def sample_cleanup(
        cls,
        task_name: str,
        config: SandboxEnvironmentConfigType | None,
        environments: dict[str, SandboxEnvironment],
        interrupted: bool,
    ) -> None:
        async def _cleanup_one(env_instance: SandboxEnvironment) -> None:
            if not isinstance(env_instance, CodewireSandboxEnvironment):
                return
            sandbox = env_instance._sandbox

            def _delete() -> None:
                try:
                    try:
                        sandbox.delete()
                    except Exception as exc:
                        if not is_not_found_error(exc) and not is_destroying_error(exc):
                            raise
                finally:
                    close = getattr(sandbox, "close", None)
                    if callable(close):
                        close()

            await asyncio.to_thread(_delete)

        outcomes = await asyncio.gather(
            *(_cleanup_one(env_instance) for env_instance in environments.values()),
            return_exceptions=True,
        )
        errors = [err for err in outcomes if isinstance(err, BaseException)]
        if errors:
            if interrupted:
                for err in errors:
                    logger.warning("Codewire sandbox cleanup error during interrupt: %s", err)
                return
            raise errors[0]

    @classmethod
    async def cli_cleanup(cls, id: str | None) -> None:
        sandbox_cls = cls._get_sandbox_cls()

        def _cleanup() -> None:
            if id is not None:
                try:
                    sandbox = sandbox_cls.get(id)
                except Exception as exc:
                    if is_not_found_error(exc):
                        return
                    raise
                try:
                    try:
                        sandbox.delete()
                    except Exception as exc:
                        if not is_not_found_error(exc) and not is_destroying_error(exc):
                            raise
                finally:
                    close = getattr(sandbox, "close", None)
                    if callable(close):
                        close()
                return

            sandboxes = sandbox_cls.list(labels={"inspect.provider": "codewire"})
            for sandbox in sandboxes:
                try:
                    try:
                        sandbox.delete()
                    except Exception as exc:
                        if not is_not_found_error(exc) and not is_destroying_error(exc):
                            raise
                finally:
                    close = getattr(sandbox, "close", None)
                    if callable(close):
                        close()

        await asyncio.to_thread(_cleanup)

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
    ) -> ExecResult[str]:
        if not cmd:
            raise ValueError("cmd must be a non-empty list of arguments")
        if timeout is not None and (isinstance(timeout, bool) or timeout <= 0):
            raise ValueError(f"timeout must be a positive integer, got {timeout!r}")

        resolved_cwd = (
            _resolve_sandbox_path(self._working_directory, cwd)
            if cwd is not None
            else self._working_directory
        )

        effective_cmd: list[str]
        if user is not None:
            safe_user = _validate_user(user)
            effective_cmd = ["su", "-s", "/bin/sh", safe_user, "-c", shlex.join(cmd)]
        else:
            effective_cmd = list(cmd)

        def _run() -> Any:
            try:
                return self._sandbox.commands.run(
                    effective_cmd,
                    cwd=resolved_cwd,
                    env=dict(env) if env is not None else None,
                    timeout=timeout,
                    stdin=input,
                )
            except Exception as exc:
                if is_timeout_error(exc):
                    raise TimeoutError(str(exc)) from exc
                if is_permission_denied_error(exc):
                    raise PermissionError(str(exc)) from exc
                raise

        result = await asyncio.to_thread(_run)
        stdout = result.stdout
        stderr = result.stderr

        max_output = SandboxEnvironmentLimits.MAX_EXEC_OUTPUT_SIZE
        total_bytes = len(stdout.encode("utf-8", errors="replace")) + len(
            stderr.encode("utf-8", errors="replace")
        )
        if total_bytes > max_output:
            combined = stdout if not stderr else f"{stdout}\n{stderr}"
            raise OutputLimitExceededError(
                limit_str=SandboxEnvironmentLimits.MAX_EXEC_OUTPUT_SIZE_STR,
                truncated_output=_truncate_utf8(combined, max_output),
            )

        return ExecResult(
            success=(result.exit_code == 0),
            returncode=result.exit_code,
            stdout=stdout,
            stderr=stderr,
        )

    async def write_file(
        self,
        file: str,
        contents: str | bytes,
        *,
        user: str | None = None,
    ) -> None:
        resolved_path = _resolve_sandbox_path(self._working_directory, file)
        if user is not None:
            safe_user = _validate_user(user)
            quoted = shlex.quote(resolved_path)
            script = (
                f"p={quoted}; "
                '[ ! -d "$p" ] || exit 21; '
                'mkdir -p -- "$(dirname "$p")" && cat > "$p"'
            )
            result = await self.exec(
                ["/bin/sh", "-c", script],
                input=contents,
                user=safe_user,
            )
            if result.returncode == 21:
                raise IsADirectoryError(resolved_path)
            if not result.success:
                err_lower = result.stderr.lower()
                if "permission denied" in err_lower:
                    raise PermissionError(result.stderr.strip() or resolved_path)
                raise OSError(result.stderr.strip() or f"Failed to write {resolved_path}")
            return

        def _write() -> None:
            try:
                try:
                    entry = self._sandbox.files.stat(resolved_path)
                except Exception as exc:
                    if not is_not_found_error(exc):
                        raise
                    entry = None
                if entry is not None and entry.get("is_dir"):
                    raise IsADirectoryError(resolved_path)
                self._sandbox.files.write(resolved_path, contents)
            except IsADirectoryError:
                raise
            except Exception as exc:
                if is_timeout_error(exc):
                    raise TimeoutError(str(exc)) from exc
                if is_permission_denied_error(exc):
                    raise PermissionError(str(exc)) from exc
                raise

        await asyncio.to_thread(_write)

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

    async def read_file(
        self,
        file: str,
        text: bool = True,
        *,
        user: str | None = None,
    ) -> str | bytes:
        resolved_path = _resolve_sandbox_path(self._working_directory, file)
        max_size = SandboxEnvironmentLimits.MAX_READ_FILE_SIZE
        if user is not None:
            safe_user = _validate_user(user)
            quoted = shlex.quote(resolved_path)
            script = (
                f"p={quoted}; "
                '[ -e "$p" ] || exit 2; '
                '[ ! -d "$p" ] || exit 21; '
                f'size=$(wc -c < "$p") || exit 13; '
                f'[ "$size" -le {max_size} ] || exit 27; '
                'base64 < "$p"'
            )
            result = await self.exec(["/bin/sh", "-c", script], user=safe_user)
            if result.returncode == 2:
                raise FileNotFoundError(resolved_path)
            if result.returncode == 21:
                raise IsADirectoryError(resolved_path)
            if result.returncode == 27:
                raise OutputLimitExceededError(
                    limit_str=SandboxEnvironmentLimits.MAX_READ_FILE_SIZE_STR,
                    truncated_output=None,
                )
            if not result.success:
                err_lower = result.stderr.lower()
                if result.returncode == 13 or "permission denied" in err_lower:
                    raise PermissionError(result.stderr.strip() or resolved_path)
                raise OSError(result.stderr.strip() or f"Failed to read {resolved_path}")
            raw = base64.b64decode(result.stdout.encode("ascii"))
            if len(raw) > max_size:
                raise OutputLimitExceededError(
                    limit_str=SandboxEnvironmentLimits.MAX_READ_FILE_SIZE_STR,
                    truncated_output=None,
                )
            return raw.decode("utf-8") if text else raw

        def _read() -> bytes:
            try:
                entry = self._sandbox.files.stat(resolved_path)
                if entry.get("is_dir"):
                    raise IsADirectoryError(resolved_path)
                size = entry.get("size")
                if isinstance(size, int) and size > max_size:
                    raise OutputLimitExceededError(
                        limit_str=SandboxEnvironmentLimits.MAX_READ_FILE_SIZE_STR,
                        truncated_output=None,
                    )
                data = self._sandbox.files.read_bytes(resolved_path)
            except (IsADirectoryError, OutputLimitExceededError):
                raise
            except Exception as exc:
                if is_not_found_error(exc):
                    raise FileNotFoundError(resolved_path) from exc
                if is_permission_denied_error(exc):
                    raise PermissionError(str(exc)) from exc
                if is_timeout_error(exc):
                    raise TimeoutError(str(exc)) from exc
                raise

            if len(data) > max_size:
                raise OutputLimitExceededError(
                    limit_str=SandboxEnvironmentLimits.MAX_READ_FILE_SIZE_STR,
                    truncated_output=None,
                )
            return data

        raw = await asyncio.to_thread(_read)
        if text:
            return raw.decode("utf-8")
        return raw

    async def connection(self, *, user: str | None = None) -> SandboxConnection:
        return SandboxConnection(
            type="codewire",
            command=f"cw shell {self.sandbox_id}",
        )

    async def snapshot(self, name: str | None = None) -> Any:
        """Capture a Codewire snapshot of this sandbox."""
        return await asyncio.to_thread(self._sandbox.snapshot, name)
