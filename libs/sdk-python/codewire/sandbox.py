"""Native high-level Sandbox handle over Codewire's Connect API."""

from __future__ import annotations

import math
import os
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, overload

from google.protobuf.duration_pb2 import Duration
from google.protobuf.empty_pb2 import Empty
from google.protobuf.timestamp_pb2 import Timestamp

from codewire._context import ConnectContext
from codewire._settings import report_once, resolve_settings
from codewire._transport import ConnectTransport
from codewire.code_interpreter import (
    CodeContext,
    CodeExecution,
    CodeLanguage,
    ExecutionError,
    ExecutionResult,
    _SandboxCodeInterpreter,
)
from codewire.environment import Environment
from codewire.browser import Browser
from codewire.environments import Environments
from codewire.errors import (
    CodewireError,
    CommandExitError,
    TimeoutError as CodewireTimeoutError,
)
from codewire.sessions import (
    EnvironmentSession,
    SandboxSession,
    SandboxSessions,
    SessionAttachEvent,
    SessionAttachment,
    SessionHandle,
    SessionOutputChunk,
    SessionOutputGap,
    SessionOutputPage,
    SessionProgramStatus,
    _TERMINAL_SESSION_STATES,
    _build_launch_request,
    _output_page_from_proto,
    _session_from_proto,
    _validate_non_negative_int,
    _validate_positive_uint64,
)
from codewire.v1.environment_session_connect import EnvironmentSessionServiceClientSync
from codewire.v1.environment_session_pb2 import (
    GetSessionRequest,
    ListSessionsRequest,
    ReadSessionOutputRequest,
    RestartSessionRequest,
    SendSessionInputRequest,
    StopSessionRequest,
)
from codewire.v1.exec_connect import ExecServiceClientSync
from codewire.v1.exec_pb2 import (
    ExecRequest,
    RunRequest,
    RunStart,
    StreamExecRequest,
)
from codewire.v1.snapshot_connect import SnapshotServiceClientSync
from codewire.v1.snapshot_pb2 import (
    SNAPSHOT_STATE_CAPTURING,
    SNAPSHOT_STATE_DELETING,
    SNAPSHOT_STATE_FAILED,
    SNAPSHOT_STATE_READY,
    CreateSnapshotRequest,
    Snapshot,
)

_WRITE_MANY_LIMIT_BYTES = 16 * 1024 * 1024
_STDIN_CHUNK_BYTES = 32 * 1024
_DEFAULT_POLL_INTERVAL = 0.2
# Give server-enforced Exec/Run timeouts a 5s transport buffer so the server's
# structured DEADLINE_EXCEEDED arrives before the client cancels the HTTP call.
_SERVER_TIMEOUT_BUFFER_MS = 5_000

_SNAPSHOT_STATE_NAMES = {
    SNAPSHOT_STATE_CAPTURING: "capturing",
    SNAPSHOT_STATE_READY: "ready",
    SNAPSHOT_STATE_FAILED: "failed",
    SNAPSHOT_STATE_DELETING: "deleting",
}


def _format_timestamp(ts: Timestamp) -> str | None:
    if ts.seconds == 0 and ts.nanos == 0:
        return None
    return ts.ToJsonString()


def _to_bytes(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError("codewire: expected str or bytes")


def _normalize_command(cmd: str | Sequence[str]) -> list[str]:
    if isinstance(cmd, str):
        if not cmd.strip():
            raise ValueError("codewire: command must be a non-empty string")
        return ["/bin/sh", "-c", cmd]
    if isinstance(cmd, Sequence) and not isinstance(cmd, (bytes, bytearray)):
        parts = list(cmd)
        if not parts:
            raise ValueError("codewire: command must be a non-empty sequence of strings")
        if not isinstance(parts[0], str) or not parts[0]:
            raise ValueError("codewire: command executable must be a non-empty string")
        for part in parts:
            if not isinstance(part, str):
                raise ValueError("codewire: command arguments must be strings")
        return parts
    raise TypeError("codewire: command must be a str or sequence of str")


def _validate_positive_int(value: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"codewire: {field} must be a positive integer")
    return value


def _validate_non_empty_path(path: str, field: str = "path") -> str:
    if not isinstance(path, str) or not path.strip():
        raise ValueError(f"codewire: {field} must be a non-empty string")
    return path


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError("codewire: port must be an integer between 1 and 65535")
    return port


def _resolve_project_resources(resources: Mapping[str, Any] | None) -> dict[str, int] | None:
    if not resources:
        return None
    out: dict[str, int] = {}

    has_cpu = "cpu" in resources and resources["cpu"] is not None
    has_cpu_mc = "cpu_millicores" in resources and resources["cpu_millicores"] is not None
    if has_cpu and has_cpu_mc:
        raise ValueError("codewire: set either resources['cpu'] or resources['cpu_millicores'], not both")
    if has_cpu:
        cpu = resources["cpu"]
        if isinstance(cpu, bool) or not isinstance(cpu, (int, float)) or not math.isfinite(cpu) or cpu <= 0:
            raise ValueError("codewire: resources['cpu'] must be a positive number")
        out["cpu_millicores"] = round(cpu * 1000)
    elif has_cpu_mc:
        out["cpu_millicores"] = _validate_positive_int(resources["cpu_millicores"], "resources['cpu_millicores']")

    has_mem_mb = "memory_mb" in resources and resources["memory_mb"] is not None
    has_mem_mib = "memory_mib" in resources and resources["memory_mib"] is not None
    if has_mem_mb and has_mem_mib:
        raise ValueError("codewire: set either resources['memory_mb'] or resources['memory_mib'], not both")
    if has_mem_mib:
        out["memory_mib"] = _validate_positive_int(resources["memory_mib"], "resources['memory_mib']")
    elif has_mem_mb:
        out["memory_mib"] = _validate_positive_int(resources["memory_mb"], "resources['memory_mb']")

    has_disk_gb = "disk_gb" in resources and resources["disk_gb"] is not None
    has_disk_gib = "disk_gib" in resources and resources["disk_gib"] is not None
    if has_disk_gb and has_disk_gib:
        raise ValueError("codewire: set either resources['disk_gb'] or resources['disk_gib'], not both")
    if has_disk_gib:
        out["disk_gib"] = _validate_positive_int(resources["disk_gib"], "resources['disk_gib']")
    elif has_disk_gb:
        out["disk_gib"] = _validate_positive_int(resources["disk_gb"], "resources['disk_gb']")

    return out or None


def _resolve_project_secrets(
    secrets: str | Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if secrets is None:
        return None
    if isinstance(secrets, str):
        trimmed = secrets.strip()
        if not trimmed or any(ch.isspace() for ch in trimmed):
            raise ValueError(
                "codewire: secrets selector must be a non-empty string without whitespace"
            )
        if trimmed.startswith("local:"):
            raise ValueError("codewire: cloud sandboxes cannot use local secrets")
        has_platform = trimmed.startswith("platform:")
        selector = trimmed.removeprefix("platform:")
        if not selector:
            raise ValueError("codewire: secrets project selector must not be empty")
        if "/" in selector:
            parts = selector.split("/")
            if (
                len(parts) != 2
                or not parts[0]
                or not parts[1]
                or parts[0].startswith("local:")
                or ":" in parts[1]
            ):
                raise ValueError(
                    "codewire: secrets selector must be 'project' or 'project/environment'"
                )
            return {
                "project": f"platform:{parts[0]}" if has_platform else parts[0],
                "environment": parts[1],
            }
        return {"project": trimmed}
    if isinstance(secrets, Mapping):
        project = secrets.get("project")
        environment = secrets.get("environment")
        user = secrets.get("user")
        if (
            user == "local"
            or (isinstance(project, str) and project.startswith("local:"))
            or (isinstance(environment, str) and environment.startswith("local:"))
        ):
            raise ValueError("codewire: cloud sandboxes cannot use local secrets")
        if environment and not project:
            raise ValueError("codewire: secrets['environment'] requires secrets['project']")
        out: dict[str, Any] = {}
        for key in ("project", "environment", "organization", "user"):
            if key in secrets and secrets[key] is not None:
                out[key] = secrets[key]
        unknown = set(secrets.keys()) - {"project", "environment", "organization", "user"}
        if unknown:
            raise ValueError(
                f"codewire: unexpected secrets field(s): {', '.join(sorted(str(k) for k in unknown))}"
            )
        return out or None
    raise TypeError("codewire: secrets must be a str selector or mapping")


@dataclass(frozen=True)
class CommandResult:
    """Output of a completed command."""

    exit_code: int
    stdout: str
    stderr: str

    def check(self, command: str | Sequence[str] = "") -> CommandResult:
        """Raise ``CommandExitError`` if ``exit_code`` is non-zero."""
        if self.exit_code != 0:
            cmd = command if isinstance(command, str) else list(command)
            raise CommandExitError(self.exit_code, self.stdout, self.stderr, cmd)
        return self


@dataclass(frozen=True)
class SandboxCreateAndExecResult:
    """Combined result of ``Sandbox.create_and_exec`` / ``client.sandboxes.create_and_exec``."""

    sandbox: Sandbox
    result: CommandResult


@dataclass(frozen=True)
class SandboxSnapshotLiveCheckpoint:
    """Verified Cloud Hypervisor live VM checkpoint metadata on a snapshot."""

    memory_bytes: int
    vcpu_count: int
    memory_mib: int
    disk_gib: int
    restorable_live: bool
    live_restore_unavailable_reason: str = ""


@dataclass(frozen=True)
class SandboxSnapshot:
    """Hosted snapshot returned by ``sandbox.snapshot()``."""

    id: str
    org_id: str
    name: str
    source_environment_id: str
    state: str
    failure_code: str | None = None
    size_bytes: int | None = None
    created_at: str | None = None
    last_used_at: str | None = None
    has_live_checkpoint: bool = False
    live_checkpoint: SandboxSnapshotLiveCheckpoint | None = None


def _snapshot_from_proto(snapshot: Snapshot) -> SandboxSnapshot:
    live_checkpoint = (
        SandboxSnapshotLiveCheckpoint(
            memory_bytes=snapshot.live_checkpoint.memory_bytes,
            vcpu_count=snapshot.live_checkpoint.vcpu_count,
            memory_mib=snapshot.live_checkpoint.memory_mib,
            disk_gib=snapshot.live_checkpoint.disk_gib,
            restorable_live=snapshot.live_checkpoint.restorable_live,
            live_restore_unavailable_reason=snapshot.live_checkpoint.live_restore_unavailable_reason,
        )
        if snapshot.HasField("live_checkpoint")
        else None
    )
    return SandboxSnapshot(
        id=snapshot.id,
        org_id=snapshot.org_id,
        name=snapshot.name,
        source_environment_id=snapshot.source_environment_id,
        state=_SNAPSHOT_STATE_NAMES.get(snapshot.state, "unspecified"),
        failure_code=snapshot.failure_code if snapshot.HasField("failure_code") else None,
        size_bytes=snapshot.size_bytes if snapshot.HasField("size_bytes") else None,
        created_at=_format_timestamp(snapshot.created_at) if snapshot.HasField("created_at") else None,
        last_used_at=_format_timestamp(snapshot.last_used_at) if snapshot.HasField("last_used_at") else None,
        has_live_checkpoint=snapshot.has_live_checkpoint,
        live_checkpoint=live_checkpoint,
    )


class CommandHandle:
    """Handle to a durable command session launched with ``background=True``."""

    def __init__(
        self,
        context: ConnectContext,
        environment_id: str,
        session: SandboxSession,
        *,
        on_stdout: Callable[[str], Any] | None = None,
        on_stderr: Callable[[str], Any] | None = None,
    ) -> None:
        self._context = context
        self._environment_id = environment_id
        self._sessions = context.transport.client(EnvironmentSessionServiceClientSync)
        self._session = session
        self.session_id = session.session_id
        self.command = list(session.command)
        self._on_stdout = on_stdout
        self._on_stderr = on_stderr
        self._cursor = 0

    @property
    def session(self) -> SandboxSession:
        """Latest cached ``SandboxSession`` metadata for this handle."""
        return self._session

    @property
    def name(self) -> str:
        """Session label, or empty string when unnamed."""
        return self._session.name

    def status(self) -> SandboxSession:
        """Fetch the latest durable session status."""
        response = self._context.unary(
            self._sessions.get_session,
            GetSessionRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                session_id=self.session_id,
            ),
        )
        if not response.HasField("session"):
            raise RuntimeError("session response omitted session")
        self._session = _session_from_proto(response.session)
        return self._session

    def send_stdin(self, data: str | bytes) -> None:
        """Write bytes or UTF-8 text to the session's stdin."""
        payload = _to_bytes(data)
        if not payload:
            raise ValueError("codewire: stdin payload must not be empty")
        self._context.unary(
            self._sessions.send_session_input,
            SendSessionInputRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                session_id=self.session_id,
                data=payload,
            ),
        )

    def read_output(
        self,
        *,
        offset: int = 0,
        limit: int | None = None,
        max_bytes: int | None = None,
        allow_history_gap: bool = False,
    ) -> SessionOutputPage:
        """Read retained output chunks starting from ``offset``."""
        valid_offset = _validate_non_negative_int(offset, "offset")
        if max_bytes is not None and limit is not None:
            raise ValueError("codewire: set either max_bytes or limit, not both")
        effective_limit = (
            _validate_non_negative_int(max_bytes, "max_bytes")
            if max_bytes is not None
            else (
                _validate_non_negative_int(limit, "limit")
                if limit is not None
                else 0
            )
        )
        response = self._context.unary(
            self._sessions.read_session_output,
            ReadSessionOutputRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                session_id=self.session_id,
                offset=valid_offset,
                limit=effective_limit,
                allow_history_gap=allow_history_gap,
            ),
        )
        return _output_page_from_proto(response)

    def kill(self) -> None:
        """Stop the running session."""
        response = self._context.unary(
            self._sessions.stop_session,
            StopSessionRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                session_id=self.session_id,
            ),
        )
        if response.HasField("session"):
            self._session = _session_from_proto(response.session)

    def restart(self, *, expected_launch_generation: int | None = None) -> SandboxSession:
        """Restart the durable session via ``RestartSession``."""
        request = RestartSessionRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            session_id=self.session_id,
        )
        if expected_launch_generation is not None:
            request.expected_launch_generation = _validate_positive_uint64(
                expected_launch_generation, "expected_launch_generation"
            )
        response = self._context.unary(self._sessions.restart_session, request)
        if not response.HasField("session"):
            raise RuntimeError("restart session response omitted session")
        self._session = _session_from_proto(response.session)
        return self._session

    def attach(
        self,
        *,
        output_offset: int = 0,
        input_stream: str = "",
        input_offset: int = 0,
        timeout: float | None = None,
    ) -> SessionAttachment:
        """Open a bidirectional ``AttachSession`` stream to this session."""
        return SessionAttachment(
            self._context,
            self._sessions,
            self._environment_id,
            self.session_id,
            output_offset=output_offset,
            input_stream=input_stream,
            input_offset=input_offset,
            timeout=timeout,
        )

    def wait(
        self,
        *,
        timeout: float | None = None,
        poll_interval: float = _DEFAULT_POLL_INTERVAL,
        check: bool = False,
    ) -> CommandResult:
        """Poll until the session reaches a terminal state and return its output."""
        deadline = time.monotonic() + timeout if timeout is not None else None
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []

        def drain() -> None:
            while True:
                page = self.read_output(offset=self._cursor, allow_history_gap=True)
                for chunk in page.chunks:
                    if chunk.stream == "stderr":
                        stderr_parts.append(chunk.text)
                        if self._on_stderr is not None:
                            self._on_stderr(chunk.text)
                    else:
                        stdout_parts.append(chunk.text)
                        if self._on_stdout is not None:
                            self._on_stdout(chunk.text)
                advanced = page.next_offset > self._cursor
                self._cursor = page.next_offset
                if not advanced or not page.chunks or page.eof:
                    return

        while True:
            drain()
            session = self.status()
            if session.state in _TERMINAL_SESSION_STATES:
                drain()
                exit_code = (
                    session.exit_code
                    if session.exit_code is not None
                    else (0 if session.state == "exited" else 1)
                )
                result = CommandResult(
                    exit_code=exit_code,
                    stdout="".join(stdout_parts),
                    stderr="".join(stderr_parts),
                )
                return result.check(self.command) if check else result
            if deadline is not None and time.monotonic() >= deadline:
                raise CodewireTimeoutError(
                    f"command session {self.session_id} did not finish within {timeout}s",
                    reason="TIMEOUT",
                )
            time.sleep(poll_interval)


class TerminalSession(CommandHandle):
    """Handle to a PTY session opened via ``sandbox.terminal.open``."""

    def __init__(
        self,
        context: ConnectContext,
        environment_id: str,
        session: SandboxSession,
        *,
        cols: int,
        rows: int,
    ) -> None:
        super().__init__(context, environment_id, session)
        self.cols = cols
        self.rows = rows

    def close(self) -> None:
        """Alias for ``kill()`` to close the terminal session."""
        self.kill()


class SandboxCommands:
    """Command execution namespace on a ``Sandbox``."""

    def __init__(self, context: ConnectContext, environment_id: str) -> None:
        self._context = context
        self._environment_id = environment_id
        self._exec = context.transport.client(ExecServiceClientSync)
        self._sessions = context.transport.client(EnvironmentSessionServiceClientSync)

    @overload
    def run(
        self,
        cmd: str | Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        on_stdout: Callable[[str], Any] | None = None,
        on_stderr: Callable[[str], Any] | None = None,
        background: Literal[True],
        stdin: str | bytes | None = None,
        user: str | None = None,
        check: bool = False,
        name: str | None = None,
        parent_session_id: str | None = None,
        end_after_detached_seconds: int | None = None,
    ) -> CommandHandle: ...

    @overload
    def run(
        self,
        cmd: str | Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        on_stdout: Callable[[str], Any] | None = None,
        on_stderr: Callable[[str], Any] | None = None,
        background: Literal[False] = False,
        stdin: str | bytes | None = None,
        user: str | None = None,
        check: bool = False,
        name: str | None = None,
        parent_session_id: str | None = None,
        end_after_detached_seconds: int | None = None,
    ) -> CommandResult: ...

    def run(
        self,
        cmd: str | Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        on_stdout: Callable[[str], Any] | None = None,
        on_stderr: Callable[[str], Any] | None = None,
        background: bool = False,
        stdin: str | bytes | None = None,
        user: str | None = None,
        check: bool = False,
        name: str | None = None,
        parent_session_id: str | None = None,
        end_after_detached_seconds: int | None = None,
    ) -> CommandResult | CommandHandle:
        argv = _normalize_command(cmd)
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
                raise ValueError("codewire: timeout must be a positive number of seconds")

        if background:
            if user:
                raise ValueError("codewire: user is not supported for background sessions")
            return self._launch_background(
                argv,
                cwd=cwd,
                env=env,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
                stdin=stdin,
                name=name,
                parent_session_id=parent_session_id,
                end_after_detached_seconds=end_after_detached_seconds,
            )
        if (
            name is not None
            or parent_session_id is not None
            or end_after_detached_seconds is not None
        ):
            raise ValueError(
                "codewire: name, parent_session_id, and end_after_detached_seconds are only supported for background sessions"
            )
        if stdin is not None:
            return self._run_with_stdin(
                cmd,
                argv,
                cwd=cwd,
                env=env,
                timeout=timeout,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
                stdin=stdin,
                user=user,
                check=check,
            )
        if on_stdout is not None or on_stderr is not None:
            return self._run_streaming(
                cmd,
                argv,
                cwd=cwd,
                env=env,
                timeout=timeout,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
                user=user,
                check=check,
            )
        return self._run_unary(
            cmd,
            argv,
            cwd=cwd,
            env=env,
            timeout=timeout,
            user=user,
            check=check,
        )

    def list(self) -> list[SandboxSession]:
        """List durable command and terminal sessions in this Sandbox."""
        response = self._context.unary(
            self._sessions.list_sessions,
            ListSessionsRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
            ),
        )
        return [_session_from_proto(session) for session in response.sessions]

    def get(self, session_id: str) -> CommandHandle:
        """Fetch one durable session handle by ID."""
        response = self._context.unary(
            self._sessions.get_session,
            GetSessionRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                session_id=session_id,
            ),
        )
        if not response.HasField("session"):
            raise RuntimeError("session response omitted session")
        return CommandHandle(
            self._context,
            self._environment_id,
            _session_from_proto(response.session),
        )

    def _run_unary(
        self,
        original_cmd: str | Sequence[str],
        argv: list[str],
        *,
        cwd: str | None,
        env: Mapping[str, str] | None,
        timeout: float | None,
        user: str | None,
        check: bool,
    ) -> CommandResult:
        request = ExecRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            command=argv,
            working_dir=cwd or "",
            user=user or "",
        )
        if env is not None:
            request.env.update(env)
        if timeout is not None:
            duration = Duration()
            duration.FromSeconds(math.ceil(timeout))
            request.timeout.CopyFrom(duration)
        timeout_ms = (
            math.ceil(timeout * 1000) + _SERVER_TIMEOUT_BUFFER_MS
            if timeout is not None
            else None
        )
        response = self._context.unary(self._exec.exec, request, timeout_ms=timeout_ms)
        result = CommandResult(
            exit_code=response.exit_code,
            stdout=bytes(response.stdout).decode("utf-8", errors="replace"),
            stderr=bytes(response.stderr).decode("utf-8", errors="replace"),
        )
        return result.check(original_cmd) if check else result

    def _run_streaming(
        self,
        original_cmd: str | Sequence[str],
        argv: list[str],
        *,
        cwd: str | None,
        env: Mapping[str, str] | None,
        timeout: float | None,
        on_stdout: Callable[[str], Any] | None,
        on_stderr: Callable[[str], Any] | None,
        user: str | None,
        check: bool,
    ) -> CommandResult:
        request = StreamExecRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            command=argv,
            working_dir=cwd or "",
            user=user or "",
        )
        if env is not None:
            request.env.update(env)
        if timeout is not None:
            duration = Duration()
            duration.FromSeconds(math.ceil(timeout))
            request.timeout.CopyFrom(duration)
        timeout_ms = (
            math.ceil(timeout * 1000) + _SERVER_TIMEOUT_BUFFER_MS
            if timeout is not None
            else None
        )
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        exit_code = 0
        for event in self._context.server_stream(
            self._exec.stream_exec, request, timeout_ms=timeout_ms
        ):
            kind = event.WhichOneof("event")
            if kind == "stdout":
                raw = bytes(event.stdout)
                stdout_chunks.append(raw)
                if on_stdout is not None:
                    on_stdout(raw.decode("utf-8", errors="replace"))
            elif kind == "stderr":
                raw = bytes(event.stderr)
                stderr_chunks.append(raw)
                if on_stderr is not None:
                    on_stderr(raw.decode("utf-8", errors="replace"))
            elif kind == "exit_code":
                exit_code = event.exit_code
        result = CommandResult(
            exit_code=exit_code,
            stdout=b"".join(stdout_chunks).decode("utf-8", errors="replace"),
            stderr=b"".join(stderr_chunks).decode("utf-8", errors="replace"),
        )
        return result.check(original_cmd) if check else result

    def _run_with_stdin(
        self,
        original_cmd: str | Sequence[str],
        argv: list[str],
        *,
        cwd: str | None,
        env: Mapping[str, str] | None,
        timeout: float | None,
        on_stdout: Callable[[str], Any] | None,
        on_stderr: Callable[[str], Any] | None,
        stdin: str | bytes,
        user: str | None,
        check: bool,
    ) -> CommandResult:
        stdin_bytes = _to_bytes(stdin)
        org_id = self._context.resolve_org_id()

        def requests() -> Iterator[RunRequest]:
            start = RunStart(
                org_id=org_id,
                environment_id=self._environment_id,
                command=argv,
                working_dir=cwd or "",
                allocate_tty=False,
                user=user or "",
            )
            if env is not None:
                start.env.update(env)
            if timeout is not None:
                duration = Duration()
                duration.FromSeconds(math.ceil(timeout))
                start.timeout.CopyFrom(duration)
            yield RunRequest(start=start)
            for offset in range(0, len(stdin_bytes), _STDIN_CHUNK_BYTES):
                yield RunRequest(stdin=stdin_bytes[offset : offset + _STDIN_CHUNK_BYTES])
            yield RunRequest(close_stdin=Empty())

        timeout_ms = (
            math.ceil(timeout * 1000) + _SERVER_TIMEOUT_BUFFER_MS
            if timeout is not None
            else None
        )
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        exit_code = 0
        for event in self._context.bidi_stream(
            self._exec.run, requests(), timeout_ms=timeout_ms
        ):
            kind = event.WhichOneof("event")
            if kind == "stdout":
                raw = bytes(event.stdout)
                stdout_chunks.append(raw)
                if on_stdout is not None:
                    on_stdout(raw.decode("utf-8", errors="replace"))
            elif kind == "stderr":
                raw = bytes(event.stderr)
                stderr_chunks.append(raw)
                if on_stderr is not None:
                    on_stderr(raw.decode("utf-8", errors="replace"))
            elif kind == "exit_code":
                exit_code = event.exit_code
        result = CommandResult(
            exit_code=exit_code,
            stdout=b"".join(stdout_chunks).decode("utf-8", errors="replace"),
            stderr=b"".join(stderr_chunks).decode("utf-8", errors="replace"),
        )
        return result.check(original_cmd) if check else result

    def _launch_background(
        self,
        argv: list[str],
        *,
        cwd: str | None,
        env: Mapping[str, str] | None,
        on_stdout: Callable[[str], Any] | None,
        on_stderr: Callable[[str], Any] | None,
        stdin: str | bytes | None,
        name: str | None = None,
        parent_session_id: str | None = None,
        end_after_detached_seconds: int | None = None,
    ) -> CommandHandle:
        request = _build_launch_request(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            argv=argv,
            working_dir=cwd,
            env=env,
            pty=False,
            name=name,
            parent_session_id=parent_session_id,
            end_after_detached_seconds=end_after_detached_seconds,
        )
        response = self._context.unary(self._sessions.launch_session, request)
        if not response.HasField("session"):
            raise RuntimeError("launch session response omitted session")
        handle = CommandHandle(
            self._context,
            self._environment_id,
            _session_from_proto(response.session),
            on_stdout=on_stdout,
            on_stderr=on_stderr,
        )
        if stdin is not None:
            payload = _to_bytes(stdin)
            if payload:
                handle.send_stdin(payload)
        return handle


class SandboxTerminal:
    """Terminal (PTY) namespace on a ``Sandbox``."""

    def __init__(self, context: ConnectContext, environment_id: str) -> None:
        self._context = context
        self._environment_id = environment_id
        self._sessions = context.transport.client(EnvironmentSessionServiceClientSync)

    def open(
        self,
        cols: int = 80,
        rows: int = 24,
        *,
        command: str | Sequence[str] | None = None,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        term: str = "xterm-256color",
        name: str | None = None,
        parent_session_id: str | None = None,
        end_after_detached_seconds: int | None = None,
    ) -> TerminalSession:
        """Open a durable PTY session in this Sandbox."""
        valid_cols = _validate_positive_int(cols, "cols")
        valid_rows = _validate_positive_int(rows, "rows")
        argv = _normalize_command(command) if command is not None else []
        request = _build_launch_request(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            argv=argv,
            working_dir=cwd,
            env=env,
            pty=True,
            term=term,
            columns=valid_cols,
            rows=valid_rows,
            name=name,
            parent_session_id=parent_session_id,
            end_after_detached_seconds=end_after_detached_seconds,
        )
        response = self._context.unary(self._sessions.launch_session, request)
        if not response.HasField("session"):
            raise RuntimeError("launch session response omitted session")
        return TerminalSession(
            self._context,
            self._environment_id,
            _session_from_proto(response.session),
            cols=valid_cols,
            rows=valid_rows,
        )


class SandboxFiles:
    """High-level file operations on a ``Sandbox``."""

    def __init__(self, environment: Environment, commands: SandboxCommands) -> None:
        self._environment = environment
        self._commands = commands

    @overload
    def read(
        self, path: str, *, format: Literal["text"] = "text", encoding: str = "utf-8"
    ) -> str: ...

    @overload
    def read(
        self, path: str, *, format: Literal["bytes"], encoding: str = "utf-8"
    ) -> bytes: ...

    def read(
        self,
        path: str,
        *,
        format: Literal["text", "bytes"] = "text",
        encoding: str = "utf-8",
    ) -> str | bytes:
        """Read a file as UTF-8 text (default) or raw bytes (``format='bytes'``)."""
        validated = _validate_non_empty_path(path)
        data = self._environment.files.download(validated)
        if format == "bytes":
            return data
        if format != "text":
            raise ValueError("codewire: format must be 'text' or 'bytes'")
        return data.decode(encoding)

    def read_bytes(self, path: str) -> bytes:
        """Read a file as raw bytes."""
        return self.read(path, format="bytes")

    def write(self, path: str, data: str | bytes) -> None:
        """Write text or bytes to ``path``, creating parent directories as needed."""
        validated = _validate_non_empty_path(path)
        payload = _to_bytes(data)
        if len(payload) <= _WRITE_MANY_LIMIT_BYTES:
            self._environment.files.write_many([(validated, payload)])
            return
        self._environment.files.upload(payload, validated)

    def write_many(
        self,
        files: Mapping[str, str | bytes] | Iterable[tuple[str, str | bytes]],
    ) -> list[dict]:
        """Write multiple files atomically in one ``WriteFiles`` call."""
        entries = files.items() if isinstance(files, Mapping) else files
        pairs = [(_validate_non_empty_path(path), _to_bytes(content)) for path, content in entries]
        return self._environment.files.write_many(pairs)

    def list(self, path: str = "/") -> list[dict]:
        """List directory entries at ``path``."""
        return self._environment.files.list(path)

    def stat(self, path: str) -> dict:
        """Return metadata for ``path`` without following a final symlink."""
        return self._environment.files.stat(_validate_non_empty_path(path))

    def exists(self, path: str) -> bool:
        """Return True if ``path`` exists, False only on ``FILE_NOT_FOUND``."""
        return self._environment.files.exists(_validate_non_empty_path(path))

    def remove(self, path: str, *, recursive: bool = True, force: bool = True) -> None:
        """Remove a file, symlink, or directory via ``FileService.Remove``."""
        validated = _validate_non_empty_path(path)
        self._environment.files.remove(validated, recursive=recursive, force=force)

    def rename(self, old_path: str, new_path: str) -> None:
        """Rename or move a file or directory."""
        src = _validate_non_empty_path(old_path, "old_path")
        dst = _validate_non_empty_path(new_path, "new_path")
        self._commands.run(["mv", "--", src, dst], check=True)

    def make_dir(self, path: str, *, parents: bool = True, mode: int = 0) -> None:
        """Create a directory and any missing parent directories via ``FileService.Mkdir``."""
        validated = _validate_non_empty_path(path)
        self._environment.files.mkdir(validated, parents=parents, mode=mode)


class SandboxPorts:
    """Port preview URL namespace on a ``Sandbox``."""

    def __init__(self, environment: Environment) -> None:
        self._environment = environment

    def list(self) -> list[dict]:
        """List exposed ports on this Sandbox."""
        return self._environment.list_ports()

    def expose(
        self,
        port: int,
        *,
        label: str | None = None,
        access: str | None = None,
    ) -> dict:
        """Expose a port on this Sandbox."""
        valid_port = _validate_port(port)
        return self._environment.create_port(
            port=valid_port,
            label=label or f"port-{valid_port}",
            access=access,
        )

    def delete(self, port_id: str) -> None:
        """Remove an exposed port by its port record ID."""
        self._environment.delete_port(port_id)

    def url(
        self,
        port: int,
        *,
        access: str | None = None,
        label: str | None = None,
    ) -> str:
        """Return the preview URL for ``port``, exposing it if not already registered.

        When ``access`` is explicitly specified and the port is already exposed
        with a different access level, raises ``CodewireError`` (status 409)
        rather than silently returning a mismatched-access URL.
        """
        valid_port = _validate_port(port)
        for existing in self._environment.list_ports():
            if existing.get("port") == valid_port:
                existing_access = str(existing.get("access") or "")
                if access is not None and existing_access.lower() != access.lower():
                    raise CodewireError(
                        409,
                        f'port {valid_port} is already exposed with access "{existing_access}", not "{access}"',
                    )
                if existing.get("preview_url"):
                    return str(existing["preview_url"])
        created = self.expose(valid_port, label=label, access=access)
        preview = created.get("preview_url")
        if not preview:
            raise CodewireError(0, f"port {valid_port} has no preview URL")
        return str(preview)


class Sandbox:
    """Native high-level Sandbox handle over Codewire's Connect API."""

    def __init__(
        self,
        environment: Environment,
        context: ConnectContext,
        *,
        owns_transport: bool = False,
    ) -> None:
        self._environment = environment
        self._context = context
        self._owns_transport = owns_transport
        self._snapshots = context.transport.client(SnapshotServiceClientSync)
        self.commands = SandboxCommands(context, environment.id)
        self.files = SandboxFiles(environment, self.commands)
        self.ports = SandboxPorts(environment)
        self.terminal = SandboxTerminal(context, environment.id)
        self.sessions = SandboxSessions(context, environment.id)
        self.browser = Browser(context, environment.id)
        self._code_interpreter = _SandboxCodeInterpreter(self.commands, environment.id)

    @property
    def environment(self) -> Environment:
        """The underlying ``Environment`` object."""
        return self._environment

    @property
    def id(self) -> str:
        return self._environment.id

    @property
    def org_id(self) -> str:
        return getattr(self._environment, "org_id", self._context.org_id)

    @property
    def name(self) -> str | None:
        return getattr(self._environment, "name", None)

    @property
    def state(self) -> str:
        return getattr(self._environment, "state", "unknown")

    @property
    def labels(self) -> dict[str, str]:
        return dict(getattr(self._environment, "labels", {}) or {})

    @classmethod
    def create(
        cls,
        *,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        name: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: int | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        snapshot: str | None = None,
        working_directory: str = "/workspace",
        profile: str | None = None,
        confirm_personal_credentials: bool = False,
        secrets: str | Mapping[str, Any] | None = None,
        confirm_personal_secrets: bool = False,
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
    ) -> Sandbox:
        """Create a new Sandbox and (by default) wait until it is running."""
        sandboxes, owns = _resolve_sandboxes(
            client=client,
            api_key=api_key,
            jwt_token=jwt_token,
            organization_id=organization_id,
            api_url=api_url,
            request_timeout=request_timeout,
            http_client=http_client,
        )
        return sandboxes.create(
            image=image,
            preset=preset,
            preset_id=preset_id,
            name=name,
            env=env,
            timeout=timeout,
            resources=resources,
            labels=labels,
            network_policy=network_policy,
            snapshot=snapshot,
            working_directory=working_directory,
            profile=profile,
            confirm_personal_credentials=confirm_personal_credentials,
            secrets=secrets,
            confirm_personal_secrets=confirm_personal_secrets,
            isolation_tier=isolation_tier,
            visibility=visibility,
            network=network,
            wait=wait,
            wait_timeout=wait_timeout,
            _owns_transport=owns,
        )

    @classmethod
    def create_and_exec(
        cls,
        command: str | Sequence[str],
        *,
        cwd: str | None = None,
        command_env: Mapping[str, str] | None = None,
        command_timeout: float | None = None,
        user: str | None = None,
        check: bool = False,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        name: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: int | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        snapshot: str | None = None,
        working_directory: str = "/workspace",
        profile: str | None = None,
        confirm_personal_credentials: bool = False,
        secrets: str | Mapping[str, Any] | None = None,
        confirm_personal_secrets: bool = False,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        network: str | None = None,
        wait_timeout: float = 300,
        client: Any | None = None,
        api_key: str | None = None,
        jwt_token: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        request_timeout: float = 30,
        http_client: Any | None = None,
    ) -> SandboxCreateAndExecResult:
        """Create a new standard Sandbox and immediately run an initial command in one RPC."""
        sandboxes, owns = _resolve_sandboxes(
            client=client,
            api_key=api_key,
            jwt_token=jwt_token,
            organization_id=organization_id,
            api_url=api_url,
            request_timeout=request_timeout,
            http_client=http_client,
        )
        return sandboxes.create_and_exec(
            command,
            cwd=cwd,
            command_env=command_env,
            command_timeout=command_timeout,
            user=user,
            check=check,
            image=image,
            preset=preset,
            preset_id=preset_id,
            name=name,
            env=env,
            timeout=timeout,
            resources=resources,
            labels=labels,
            network_policy=network_policy,
            snapshot=snapshot,
            working_directory=working_directory,
            profile=profile,
            confirm_personal_credentials=confirm_personal_credentials,
            secrets=secrets,
            confirm_personal_secrets=confirm_personal_secrets,
            isolation_tier=isolation_tier,
            visibility=visibility,
            network=network,
            wait_timeout=wait_timeout,
            _owns_transport=owns,
        )

    @classmethod
    def get(
        cls,
        sandbox_id: str,
        *,
        client: Any | None = None,
        api_key: str | None = None,
        jwt_token: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        request_timeout: float = 30,
        http_client: Any | None = None,
    ) -> Sandbox:
        """Fetch an existing Sandbox by ID."""
        sandboxes, owns = _resolve_sandboxes(
            client=client,
            api_key=api_key,
            jwt_token=jwt_token,
            organization_id=organization_id,
            api_url=api_url,
            request_timeout=request_timeout,
            http_client=http_client,
        )
        return sandboxes.get(sandbox_id, _owns_transport=owns)

    @classmethod
    def list(
        cls,
        *,
        labels: Mapping[str, str] | None = None,
        state: str | None = None,
        type: str | None = None,
        client: Any | None = None,
        api_key: str | None = None,
        jwt_token: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        request_timeout: float = 30,
        http_client: Any | None = None,
    ) -> list[Sandbox]:
        """List Sandboxes, optionally filtered by ``labels`` and/or ``state``."""
        sandboxes, owns = _resolve_sandboxes(
            client=client,
            api_key=api_key,
            jwt_token=jwt_token,
            organization_id=organization_id,
            api_url=api_url,
            request_timeout=request_timeout,
            http_client=http_client,
        )
        return sandboxes.list(labels=labels, state=state, type=type, _owns_transport=owns)

    def start(self) -> None:
        """Start a stopped Sandbox."""
        self._environment.start()

    def stop(self) -> None:
        """Stop a running Sandbox."""
        self._environment.stop()
        self._code_interpreter.clear_local_state()

    def delete(self) -> None:
        """Delete this Sandbox."""
        self._environment.remove()
        self._code_interpreter.clear_local_state()

    def run_code(
        self,
        code: str,
        *,
        language: CodeLanguage | None = None,
        context: CodeContext | None = None,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
        on_stdout: Callable[[str], Any] | None = None,
        on_stderr: Callable[[str], Any] | None = None,
        on_result: Callable[[ExecutionResult], Any] | None = None,
        on_error: Callable[[ExecutionError], Any] | None = None,
    ) -> CodeExecution:
        """Execute Python, JavaScript, or TypeScript code inside a persistent stateful
        interpreter session in this Sandbox. Reuses a default per-language context
        unless an explicit ``context`` created by ``create_code_context`` is passed.
        """
        return self._code_interpreter.run_code(
            code,
            language=language,
            context=context,
            cwd=cwd,
            env=env,
            timeout=timeout,
            cancel=cancel,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
            on_result=on_result,
            on_error=on_error,
        )

    def create_code_context(
        self,
        *,
        language: CodeLanguage = "python",
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        request_timeout: float | None = None,
    ) -> CodeContext:
        """Create an isolated persistent interpreter context inside this Sandbox."""
        return self._code_interpreter.create_context(
            language=language,
            cwd=cwd,
            env=env,
            request_timeout=request_timeout,
        )

    def list_code_contexts(self) -> list[CodeContext]:
        """List active code interpreter contexts owned by this ``Sandbox`` handle."""
        return self._code_interpreter.list_contexts()

    def destroy_code_context(self, context: CodeContext | str) -> None:
        """Stop and remove a single code interpreter context by handle or session ID."""
        self._code_interpreter.destroy_context(context)

    def close_code_contexts(self) -> None:
        """Stop all active code interpreter contexts owned by this ``Sandbox`` handle."""
        self._code_interpreter.close_all()

    def set_timeout(self, seconds: int) -> None:
        """Extend this Sandbox's TTL by ``seconds``."""
        self._environment.extend_ttl(_validate_positive_int(seconds, "seconds"))

    def snapshot(self, name: str | None = None) -> SandboxSnapshot:
        """Capture a hosted disk snapshot of this Sandbox."""
        snapshot_name = (name or "").strip() or f"snap-{int(time.time() * 1000)}"
        response = self._context.unary(
            self._snapshots.create_snapshot,
            CreateSnapshotRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self.id,
                name=snapshot_name,
            ),
        )
        if not response.HasField("snapshot"):
            raise RuntimeError("snapshot response omitted snapshot")
        return _snapshot_from_proto(response.snapshot)

    def wait_ready(self, *, timeout: float = 300, interval: float = 2) -> None:
        """Wait until this Sandbox reaches state ``'running'``."""
        self._environment.wait_ready(timeout=timeout, interval=interval)

    def refresh(self) -> Sandbox:
        """Reload Sandbox metadata and state from the server."""
        updated = Environments(self._context).get(self.id)
        for key, value in updated._data.items():
            setattr(self._environment, key, value)
        self._environment._data = updated._data
        return self

    def update_labels(
        self,
        *,
        set: Mapping[str, str] | None = None,
        remove: list[str] | None = None,
        replace: bool = False,
    ) -> dict[str, str]:
        """Update or replace labels on this Sandbox."""
        updated = Environments(self._context).update_labels(
            self.id,
            set=dict(set) if set is not None else None,
            remove=remove,
            replace=replace,
        )
        self._environment.labels = dict(updated)
        self._environment._data["labels"] = dict(updated)
        return updated

    def close(self) -> None:
        """Release generated SDK clients created for this Sandbox."""
        if not self._owns_transport:
            return
        for client in (
            self._snapshots,
            self.commands._exec,
            self.commands._sessions,
            self.terminal._sessions,
            self.sessions._sessions,
        ):
            close = getattr(client, "close", None)
            if callable(close):
                close()
        self._context.transport.close()

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<Sandbox id={self.id!r} state={self.state!r}>"


class Sandboxes:
    """Client-bound entry point for creating, finding, and listing ``Sandbox`` objects."""

    def __init__(self, context: ConnectContext, environments: Environments) -> None:
        self._context = context
        self._environments = environments

    def _build_create_kwargs(
        self,
        *,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        name: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: int | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        snapshot: str | None = None,
        working_directory: str = "/workspace",
        profile: str | None = None,
        confirm_personal_credentials: bool = False,
        secrets: str | Mapping[str, Any] | None = None,
        confirm_personal_secrets: bool = False,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        network: str | None = None,
    ) -> dict[str, Any]:
        if preset is not None and preset_id is not None:
            raise ValueError("codewire: set either preset or preset_id, not both")
        project_spec: dict[str, Any] = {
            "schema_version": 1,
            "working_directory": working_directory,
        }
        if image is not None:
            project_spec["image"] = image
        if preset is not None:
            project_spec["preset"] = preset
        if env is not None:
            project_spec["environment"] = dict(env)
        resolved_resources = _resolve_project_resources(resources)
        if resolved_resources is not None:
            project_spec["resources"] = resolved_resources
        resolved_secrets = _resolve_project_secrets(secrets)
        if resolved_secrets is not None:
            project_spec["secrets"] = resolved_secrets

        ttl_seconds = _validate_positive_int(timeout, "timeout") if timeout is not None else None
        return {
            "project_spec": project_spec,
            "preset_id": preset_id,
            "name": name,
            "ttl_seconds": ttl_seconds,
            "isolation_tier": isolation_tier,
            "visibility": visibility,
            "profile": profile,
            "confirm_personal_credentials": confirm_personal_credentials,
            "confirm_personal_secrets": confirm_personal_secrets,
            "network": network,
            "source_snapshot_id": snapshot,
            "network_policy": network_policy,
            "labels": dict(labels) if labels is not None else None,
        }

    def create(
        self,
        *,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        name: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: int | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        snapshot: str | None = None,
        working_directory: str = "/workspace",
        profile: str | None = None,
        confirm_personal_credentials: bool = False,
        secrets: str | Mapping[str, Any] | None = None,
        confirm_personal_secrets: bool = False,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        network: str | None = None,
        wait: bool = True,
        wait_timeout: float = 300,
        _owns_transport: bool = False,
    ) -> Sandbox:
        create_kwargs = self._build_create_kwargs(
            image=image,
            preset=preset,
            preset_id=preset_id,
            name=name,
            env=env,
            timeout=timeout,
            resources=resources,
            labels=labels,
            network_policy=network_policy,
            snapshot=snapshot,
            working_directory=working_directory,
            profile=profile,
            confirm_personal_credentials=confirm_personal_credentials,
            secrets=secrets,
            confirm_personal_secrets=confirm_personal_secrets,
            isolation_tier=isolation_tier,
            visibility=visibility,
            network=network,
        )
        environment = self._environments.create(
            **create_kwargs,
            wait=wait,
            wait_timeout=wait_timeout,
        )
        return Sandbox(environment, self._context, owns_transport=_owns_transport)

    def create_and_exec(
        self,
        command: str | Sequence[str],
        *,
        cwd: str | None = None,
        command_env: Mapping[str, str] | None = None,
        command_timeout: float | None = None,
        user: str | None = None,
        check: bool = False,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        name: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: int | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        snapshot: str | None = None,
        working_directory: str = "/workspace",
        profile: str | None = None,
        confirm_personal_credentials: bool = False,
        secrets: str | Mapping[str, Any] | None = None,
        confirm_personal_secrets: bool = False,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        network: str | None = None,
        wait_timeout: float = 300,
        _owns_transport: bool = False,
    ) -> SandboxCreateAndExecResult:
        """Create a standard Sandbox and run an initial command in one RPC."""
        argv = _normalize_command(command)
        if command_timeout is not None and (
            isinstance(command_timeout, bool)
            or not isinstance(command_timeout, (int, float))
            or not math.isfinite(command_timeout)
            or command_timeout <= 0
        ):
            raise ValueError("codewire: command_timeout must be a positive number of seconds")
        create_kwargs = self._build_create_kwargs(
            image=image,
            preset=preset,
            preset_id=preset_id,
            name=name,
            env=env,
            timeout=timeout,
            resources=resources,
            labels=labels,
            network_policy=network_policy,
            snapshot=snapshot,
            working_directory=working_directory,
            profile=profile,
            confirm_personal_credentials=confirm_personal_credentials,
            secrets=secrets,
            confirm_personal_secrets=confirm_personal_secrets,
            isolation_tier=isolation_tier,
            visibility=visibility,
            network=network,
        )
        environment, exec_data = self._environments.create_and_exec(
            **create_kwargs,
            command=argv,
            working_dir=cwd,
            env=command_env,
            timeout=command_timeout,
            user=user,
            wait_timeout=wait_timeout,
        )
        sandbox = Sandbox(environment, self._context, owns_transport=_owns_transport)
        result = CommandResult(
            exit_code=exec_data["exit_code"],
            stdout=exec_data["stdout"],
            stderr=exec_data["stderr"],
        )
        if check:
            result.check(command)
        return SandboxCreateAndExecResult(sandbox=sandbox, result=result)

    def get(self, sandbox_id: str, *, _owns_transport: bool = False) -> Sandbox:
        environment = self._environments.get(sandbox_id)
        return Sandbox(environment, self._context, owns_transport=_owns_transport)

    def list(
        self,
        *,
        labels: Mapping[str, str] | None = None,
        state: str | None = None,
        type: str | None = None,
        _owns_transport: bool = False,
    ) -> list[Sandbox]:
        environments = self._environments.list(
            type=type,
            state=state,
            labels=dict(labels) if labels is not None else None,
        )
        return [
            Sandbox(environment, self._context, owns_transport=_owns_transport)
            for environment in environments
        ]


def _resolve_sandboxes(
    *,
    client: Any | None,
    api_key: str | None,
    jwt_token: str | None,
    organization_id: str | None,
    api_url: str | None,
    request_timeout: float,
    http_client: Any | None,
) -> tuple[Sandboxes, bool]:
    if client is not None:
        return client.sandboxes, False
    settings = resolve_settings(
        api_key=api_key,
        jwt_token=jwt_token,
        organization_id=organization_id,
        api_url=api_url,
        environ=os.environ,
        cwd=Path.cwd(),
    )
    report_once(settings.warnings)
    transport = ConnectTransport(
        settings.api_url,
        settings.bearer,
        timeout=request_timeout,
        http_client=http_client,
    )
    context = ConnectContext(
        transport, settings.organization_id, credential=settings.credential
    )
    return Sandboxes(context, Environments(context)), True
