"""Codewire sandbox backend for LangChain Deep Agents."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast

from codewire.errors import (
    CodewireError,
    NotFoundError,
    PermissionDeniedError,
    TimeoutError as CodewireTimeoutError,
)
from codewire.sandbox import Sandbox, SandboxSnapshot
from deepagents.backends.protocol import (
    ExecuteResponse,
    FileDownloadResponse,
    FileOperationError,
    FileUploadResponse,
)
from deepagents.backends.sandbox import BaseSandbox

DEFAULT_EXECUTE_TIMEOUT = 30 * 60
"""Default per-command timeout in seconds when ``execute()`` omits ``timeout``."""

_WRITE_MANY_MAX_FILES = 1000
_WRITE_MANY_MAX_BYTES = 16 * 1024 * 1024


def _validate_non_negative_int(value: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


def _validate_positive_int(value: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field} must be a positive integer")
    return value


def _is_valid_sandbox_path(path: Any) -> bool:
    return (
        isinstance(path, str)
        and bool(path)
        and path.startswith("/")
        and "\x00" not in path
    )


def _coerce_bytes(content: bytes | bytearray | memoryview) -> bytes:
    if isinstance(content, bytes):
        return content
    if isinstance(content, (bytearray, memoryview)):
        return bytes(content)
    raise TypeError("file content must be bytes")


def _combine_output(stdout: str, stderr: str) -> str:
    if stdout and stderr:
        separator = "" if stdout.endswith("\n") else "\n"
        return f"{stdout}{separator}{stderr}"
    return stdout or stderr


def _truncate_output(
    output: str, max_output_bytes: int | None
) -> tuple[str, bool]:
    if max_output_bytes is None:
        return output, False
    encoded = output.encode("utf-8")
    if len(encoded) <= max_output_bytes:
        return output, False
    return encoded[:max_output_bytes].decode("utf-8", errors="ignore"), True


def _map_file_error(
    error: Exception,
    *,
    path: str,
    sandbox: Sandbox | None,
    check_directory: bool,
) -> FileOperationError | str:
    if isinstance(error, ValueError):
        return "invalid_path"
    if isinstance(error, (FileNotFoundError, NotADirectoryError)):
        return "file_not_found"
    if isinstance(error, PermissionError):
        return "permission_denied"
    if isinstance(error, IsADirectoryError):
        return "is_directory"
    if isinstance(error, NotFoundError):
        reason = error.reason.upper()
        if reason and reason not in {"FILE_NOT_FOUND", "NOT_FOUND"}:
            return error.detail or str(error)
        return "file_not_found"
    if isinstance(error, PermissionDeniedError):
        return "permission_denied"
    if isinstance(error, CodewireError):
        reason = error.reason.upper()
        detail = error.detail.lower()
        if reason == "FILE_NOT_FOUND" or (error.status == 404 and not reason):
            return "file_not_found"
        if (
            error.status == 403
            or reason == "PERMISSION_DENIED"
            or "permission denied" in detail
        ):
            return "permission_denied"
        if "is a directory" in detail or "is_directory" in detail:
            return "is_directory"
        if "not a regular file" in detail:
            if check_directory and sandbox is not None:
                try:
                    entry = sandbox.files.stat(path)
                except Exception:  # noqa: BLE001
                    return "invalid_path"
                if isinstance(entry, Mapping) and entry.get("is_dir"):
                    return "is_directory"
            return "invalid_path"
        if error.status == 400 or reason == "INVALID_PATH":
            return "invalid_path"
        return error.detail or str(error)
    return str(error)


class CodewireSandbox(BaseSandbox):
    """Codewire sandbox backend conforming to Deep Agents' ``SandboxBackendProtocol``.

    Inherits filesystem helpers (``ls``, ``read``, ``write``, ``edit``, ``delete``,
    ``grep``, ``glob`` and their async counterparts) from ``BaseSandbox`` while
    implementing command execution and batch file transfer natively over the
    Codewire Python SDK.
    """

    def __init__(
        self,
        sandbox: Sandbox,
        *,
        timeout: int = DEFAULT_EXECUTE_TIMEOUT,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        max_output_bytes: int | None = None,
        delete_on_close: bool = False,
    ) -> None:
        """Wrap an existing ``codewire.Sandbox`` instance.

        Args:
            sandbox: Running Codewire ``Sandbox`` handle.
            timeout: Default per-command timeout in seconds when ``execute()`` is
                called with ``timeout=None``. ``0`` disables timeouts.
            cwd: Optional default working directory passed to ``commands.run``.
            env: Optional default environment variables passed to ``commands.run``.
            max_output_bytes: Optional UTF-8 byte cap on ``ExecuteResponse.output``.
                When ``None`` (default), output is returned untruncated.
            delete_on_close: When ``True``, ``close()`` (and exiting a ``with``
                block) deletes the remote sandbox before closing its transport.
        """
        self._default_timeout = _validate_non_negative_int(timeout, "timeout")
        if max_output_bytes is not None:
            _validate_positive_int(max_output_bytes, "max_output_bytes")
        self._sandbox = sandbox
        self._cwd = cwd
        self._env = dict(env) if env is not None else None
        self._max_output_bytes = max_output_bytes
        self._delete_on_close = delete_on_close
        self._deleted = False
        self._closed = False

    @classmethod
    def create(
        cls,
        *,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        name: str | None = None,
        env: Mapping[str, str] | None = None,
        ttl: int | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        snapshot: str | None = None,
        working_directory: str = "/workspace",
        profile: str | None = None,
        confirm_personal_credentials: bool = False,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        network: str | None = None,
        wait: bool = True,
        wait_timeout: float = 300,
        client: Any | None = None,
        api_key: str | None = None,
        jwt_token: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        request_timeout: float = 30,
        http_client: Any | None = None,
        command_timeout: int = DEFAULT_EXECUTE_TIMEOUT,
        command_cwd: str | None = None,
        command_env: Mapping[str, str] | None = None,
        max_output_bytes: int | None = None,
        delete_on_close: bool = True,
    ) -> CodewireSandbox:
        """Provision a new Codewire sandbox and return a ``CodewireSandbox`` backend.

        By default ``delete_on_close=True`` so ``with CodewireSandbox.create(...)``
        deletes the provisioned sandbox when the context exits.
        """
        _validate_non_negative_int(command_timeout, "command_timeout")
        if max_output_bytes is not None:
            _validate_positive_int(max_output_bytes, "max_output_bytes")

        sandbox = Sandbox.create(
            image=image,
            preset=preset,
            preset_id=preset_id,
            name=name,
            env=env,
            timeout=ttl,
            resources=resources,
            labels=labels,
            network_policy=network_policy,
            snapshot=snapshot,
            working_directory=working_directory,
            profile=profile,
            confirm_personal_credentials=confirm_personal_credentials,
            isolation_tier=isolation_tier,
            visibility=visibility,
            network=network,
            wait=wait,
            wait_timeout=wait_timeout,
            client=client,
            api_key=api_key,
            jwt_token=jwt_token,
            organization_id=organization_id,
            api_url=api_url,
            request_timeout=request_timeout,
            http_client=http_client,
        )
        return cls(
            sandbox,
            timeout=command_timeout,
            cwd=command_cwd,
            env=command_env,
            max_output_bytes=max_output_bytes,
            delete_on_close=delete_on_close,
        )

    @classmethod
    def from_id(
        cls,
        sandbox_id: str,
        *,
        timeout: int = DEFAULT_EXECUTE_TIMEOUT,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        max_output_bytes: int | None = None,
        delete_on_close: bool = False,
        client: Any | None = None,
        api_key: str | None = None,
        jwt_token: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        request_timeout: float = 30,
        http_client: Any | None = None,
    ) -> CodewireSandbox:
        """Attach to an existing Codewire sandbox by ID."""
        _validate_non_negative_int(timeout, "timeout")
        if max_output_bytes is not None:
            _validate_positive_int(max_output_bytes, "max_output_bytes")

        sandbox = Sandbox.get(
            sandbox_id,
            client=client,
            api_key=api_key,
            jwt_token=jwt_token,
            organization_id=organization_id,
            api_url=api_url,
            request_timeout=request_timeout,
            http_client=http_client,
        )
        return cls(
            sandbox,
            timeout=timeout,
            cwd=cwd,
            env=env,
            max_output_bytes=max_output_bytes,
            delete_on_close=delete_on_close,
        )

    @property
    def id(self) -> str:
        """Return the Codewire sandbox identifier."""
        return self._sandbox.id

    @property
    def sandbox(self) -> Sandbox:
        """Return the underlying ``codewire.Sandbox`` handle."""
        return self._sandbox

    def execute(
        self,
        command: str,
        *,
        timeout: int | None = None,
    ) -> ExecuteResponse:
        """Execute a shell command inside the Codewire sandbox.

        Args:
            command: Shell command string to execute via ``/bin/sh -c``.
            timeout: Maximum time in seconds to wait for command completion.
                If ``None``, uses the backend's default timeout. ``0`` disables
                the timeout for this command.

        Returns:
            ``ExecuteResponse`` containing combined stdout/stderr output, exit
            code, and truncation flag. Timed-out commands return exit code 124.
        """
        if not isinstance(command, str):
            raise TypeError("command must be a str")
        effective_timeout = (
            self._default_timeout
            if timeout is None
            else _validate_non_negative_int(timeout, "timeout")
        )
        if not command.strip():
            return ExecuteResponse(output="", exit_code=0, truncated=False)

        run_timeout: float | None = None if effective_timeout == 0 else float(effective_timeout)
        try:
            result = self._sandbox.commands.run(
                command,
                cwd=self._cwd,
                env=self._env,
                timeout=run_timeout,
            )
        except CodewireTimeoutError:
            timeout_label = (
                f"Command timed out after {effective_timeout} seconds"
                if effective_timeout > 0
                else "Command timed out"
            )
            return ExecuteResponse(
                output=timeout_label,
                exit_code=124,
                truncated=False,
            )

        combined = _combine_output(result.stdout, result.stderr)
        output, truncated = _truncate_output(combined, self._max_output_bytes)
        return ExecuteResponse(
            output=output,
            exit_code=result.exit_code,
            truncated=truncated,
        )

    def upload_files(
        self, files: list[tuple[str, bytes]]
    ) -> list[FileUploadResponse]:
        """Upload one or more files into the sandbox, preserving input order.

        Uses Codewire's atomic ``write_many`` RPC for multi-file batches within
        the 1,000-file / 16 MiB envelope and falls back to per-file writes when
        a batch fails so partial success is preserved.
        """
        if not files:
            return []

        responses: list[FileUploadResponse | None] = [None] * len(files)
        valid_entries: list[tuple[int, str, bytes]] = []

        for index, (path, content) in enumerate(files):
            if not _is_valid_sandbox_path(path):
                responses[index] = FileUploadResponse(
                    path=path, error="invalid_path"
                )
                continue
            valid_entries.append((index, path, _coerce_bytes(content)))

        if not valid_entries:
            return cast("list[FileUploadResponse]", responses)

        total_bytes = sum(len(payload) for _, _, payload in valid_entries)
        unique_paths = len({path for _, path, _ in valid_entries}) == len(valid_entries)
        can_batch = (
            len(valid_entries) > 1
            and len(valid_entries) <= _WRITE_MANY_MAX_FILES
            and total_bytes <= _WRITE_MANY_MAX_BYTES
            and unique_paths
        )

        if can_batch:
            try:
                self._sandbox.files.write_many(
                    [(path, payload) for _, path, payload in valid_entries]
                )
            except Exception:  # noqa: BLE001 - fall back to per-file writes for partial success
                pass
            else:
                for index, path, _ in valid_entries:
                    responses[index] = FileUploadResponse(path=path, error=None)
                return cast("list[FileUploadResponse]", responses)

        for index, path, payload in valid_entries:
            try:
                self._sandbox.files.write(path, payload)
            except Exception as exc:  # noqa: BLE001
                responses[index] = FileUploadResponse(
                    path=path,
                    error=_map_file_error(
                        exc,
                        path=path,
                        sandbox=self._sandbox,
                        check_directory=False,
                    ),
                )
            else:
                responses[index] = FileUploadResponse(path=path, error=None)

        return cast("list[FileUploadResponse]", responses)

    def download_files(self, paths: list[str]) -> list[FileDownloadResponse]:
        """Download one or more files from the sandbox, preserving input order."""
        responses: list[FileDownloadResponse] = []
        for path in paths:
            if not _is_valid_sandbox_path(path):
                responses.append(
                    FileDownloadResponse(
                        path=path, content=None, error="invalid_path"
                    )
                )
                continue
            try:
                content = self._sandbox.files.read_bytes(path)
            except Exception as exc:  # noqa: BLE001
                responses.append(
                    FileDownloadResponse(
                        path=path,
                        content=None,
                        error=_map_file_error(
                            exc,
                            path=path,
                            sandbox=self._sandbox,
                            check_directory=True,
                        ),
                    )
                )
            else:
                responses.append(
                    FileDownloadResponse(path=path, content=content, error=None)
                )
        return responses

    def snapshot(self, name: str | None = None) -> SandboxSnapshot:
        """Capture a hosted Codewire disk snapshot of the underlying sandbox."""
        return self._sandbox.snapshot(name=name)

    def start(self) -> None:
        """Start the underlying stopped Codewire sandbox."""
        self._sandbox.start()

    def stop(self) -> None:
        """Stop the underlying running Codewire sandbox."""
        self._sandbox.stop()

    def terminate(self) -> None:
        """Delete the remote Codewire sandbox and close its owned transport.

        Named ``terminate()`` rather than ``delete()`` so ``BaseSandbox.delete``
        (which removes a file path inside the sandbox) remains intact.
        """
        try:
            if not self._deleted:
                self._sandbox.delete()
                self._deleted = True
        finally:
            self._sandbox.close()
            self._closed = True

    def close(self) -> None:
        """Release the backend, deleting the remote sandbox when ``delete_on_close=True``."""
        if self._closed:
            return
        try:
            if self._delete_on_close and not self._deleted:
                self._sandbox.delete()
                self._deleted = True
        finally:
            self._sandbox.close()
            self._closed = True

    def __enter__(self) -> CodewireSandbox:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"CodewireSandbox(id={self.id!r}, timeout={self._default_timeout!r})"
