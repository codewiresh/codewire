"""Managed run / durable session namespace over EnvironmentSessionService."""

from __future__ import annotations

import math
import queue
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from google.protobuf.empty_pb2 import Empty
from google.protobuf.timestamp_pb2 import Timestamp

from codewire._context import ConnectContext
from codewire.errors import TimeoutError as CodewireTimeoutError
from codewire.v1.environment_session_connect import EnvironmentSessionServiceClientSync
from codewire.v1.environment_session_pb2 import (
    ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY,
    ENVIRONMENT_SESSION_OUTPUT_STREAM_STDERR,
    ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT,
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_BLOCKED,
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_DONE,
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_ERROR,
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_IDLE,
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_UNSPECIFIED,
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_WORKING,
    ENVIRONMENT_SESSION_STATE_EXITED,
    ENVIRONMENT_SESSION_STATE_FAILED,
    ENVIRONMENT_SESSION_STATE_INTERRUPTED,
    ENVIRONMENT_SESSION_STATE_RUNNING,
    ENVIRONMENT_SESSION_STATE_STARTING,
    ENVIRONMENT_SESSION_STATE_STOPPED,
    ENVIRONMENT_SESSION_STATE_STOPPING,
    AttachSessionInput,
    AttachSessionOpen,
    AttachSessionRequest,
    AttachSessionResize,
    EnvironmentSession as ProtoEnvironmentSession,
    EnvironmentSessionOutputChunk as ProtoOutputChunk,
    EnvironmentSessionProgramStatus as ProtoProgramStatus,
    GetSessionRequest,
    LaunchSessionRequest,
    ListSessionsRequest,
    ReadSessionOutputRequest,
    ReadSessionOutputResponse,
    RestartSessionRequest,
    SendSessionInputRequest,
    StopSessionRequest,
)

_DEFAULT_POLL_INTERVAL = 0.2
_MAX_INPUT_BYTES = 64 * 1024
_MAX_END_AFTER_DETACHED_SECONDS = 604_800  # 7 days
_MAX_UINT64 = (1 << 64) - 1

_SESSION_STATE_NAMES = {
    ENVIRONMENT_SESSION_STATE_STARTING: "starting",
    ENVIRONMENT_SESSION_STATE_RUNNING: "running",
    ENVIRONMENT_SESSION_STATE_STOPPING: "stopping",
    ENVIRONMENT_SESSION_STATE_STOPPED: "stopped",
    ENVIRONMENT_SESSION_STATE_EXITED: "exited",
    ENVIRONMENT_SESSION_STATE_FAILED: "failed",
    ENVIRONMENT_SESSION_STATE_INTERRUPTED: "interrupted",
}
_TERMINAL_SESSION_STATES = frozenset({"exited", "stopped", "failed", "interrupted"})

_OUTPUT_STREAM_NAMES = {
    ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT: "stdout",
    ENVIRONMENT_SESSION_OUTPUT_STREAM_STDERR: "stderr",
    ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY: "pty",
}

_PROGRAM_STATUS_STATE_NAMES = {
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_UNSPECIFIED: "unspecified",
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_IDLE: "idle",
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_WORKING: "working",
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_BLOCKED: "blocked",
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_DONE: "done",
    ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_ERROR: "error",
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


def _validate_non_negative_int(value: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > _MAX_UINT64:
        raise ValueError(f"codewire: {field} must be a non-negative integer")
    return value


def _validate_positive_uint64(value: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0 or value > _MAX_UINT64:
        raise ValueError(f"codewire: {field} must be a positive uint64 integer")
    return value


def _validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not session_id.strip():
        raise ValueError("codewire: session_id must be a non-empty string")
    return session_id


def _validate_positive_seconds(value: float, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"codewire: {field} must be a positive number of seconds")
    return float(value)


def _validate_end_after_detached_seconds(value: int) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > _MAX_END_AFTER_DETACHED_SECONDS
    ):
        raise ValueError(
            f"codewire: end_after_detached_seconds must be an integer between 0 and {_MAX_END_AFTER_DETACHED_SECONDS}"
        )
    return value


def _validate_parent_session_id(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("codewire: parent_session_id must be a non-empty string")
    return value


def _validate_session_name(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("codewire: name must be a string")
    return value


def _validate_input_payload(data: str | bytes) -> bytes:
    payload = _to_bytes(data)
    if not payload:
        raise ValueError("codewire: input payload must not be empty")
    if len(payload) > _MAX_INPUT_BYTES:
        raise ValueError(f"codewire: input payload must not exceed {_MAX_INPUT_BYTES} bytes")
    return payload


def _build_launch_request(
    *,
    org_id: str,
    environment_id: str,
    argv: list[str],
    working_dir: str | None = None,
    env: Mapping[str, str] | None = None,
    pty: bool = False,
    term: str | None = None,
    columns: int | None = None,
    rows: int | None = None,
    name: str | None = None,
    parent_session_id: str | None = None,
    end_after_detached_seconds: int | None = None,
) -> LaunchSessionRequest:
    request = LaunchSessionRequest(
        org_id=org_id,
        environment_id=environment_id,
        command=argv,
        working_dir=working_dir or "",
        pty=pty,
        term=term or "",
    )
    if columns is not None:
        request.columns = _validate_positive_int(columns, "columns")
    if rows is not None:
        request.rows = _validate_positive_int(rows, "rows")
    if name is not None:
        request.name = _validate_session_name(name)
    if parent_session_id is not None:
        request.parent_session_id = _validate_parent_session_id(parent_session_id)
    if end_after_detached_seconds is not None:
        request.end_after_detached_seconds = _validate_end_after_detached_seconds(
            end_after_detached_seconds
        )
    if env is not None:
        request.env.update(env)
    return request


@dataclass(frozen=True)
class SessionProgramStatus:
    """Sanitized OSC 7501 Program Status Protocol report from a live PTY."""

    state: str
    app: str = ""
    kind: str = ""
    title: str = ""
    message: str = ""
    updated_at: str | None = None


@dataclass(frozen=True)
class SandboxSession:
    """Snapshot of one durable session inside a Sandbox."""

    session_id: str
    state: str
    command: list[str]
    working_dir: str
    pty: bool
    exit_code: int | None
    output_start_offset: int
    output_end_offset: int
    status_message: str
    name: str
    created_at: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    parent_session_id: str | None = None
    cleanup_unknown: bool = False
    launch_generation: int = 0
    end_after_detached_seconds: int = 0
    input_end_offset: int | None = None
    program_status: SessionProgramStatus | None = None

    @property
    def id(self) -> str:
        """Alias for ``session_id``."""
        return self.session_id


EnvironmentSession = SandboxSession


@dataclass(frozen=True)
class SessionOutputChunk:
    offset: int
    next_offset: int
    stream: str
    data: bytes
    text: str


@dataclass(frozen=True)
class SessionOutputGap:
    """Indicates that the requested output cursor preceded retained history."""

    requested_offset: int
    retained_start_offset: int


@dataclass(frozen=True)
class SessionOutputPage:
    chunks: list[SessionOutputChunk]
    next_offset: int
    eof: bool
    retained_start_offset: int
    history_gap: bool

    @property
    def output_start_offset(self) -> int:
        """Oldest retained output byte offset (alias for ``retained_start_offset``)."""
        return self.retained_start_offset

    @property
    def output_end_offset(self) -> int:
        """Next unread output byte offset (alias for ``next_offset``)."""
        return self.next_offset

    @property
    def data(self) -> bytes:
        """Concatenated raw bytes across all chunks in this page."""
        return b"".join(chunk.data for chunk in self.chunks)

    @property
    def text(self) -> str:
        """Concatenated UTF-8 decoded text across all chunks in this page."""
        return "".join(chunk.text for chunk in self.chunks)


@dataclass(frozen=True)
class SessionAttachEvent:
    """One event received from ``EnvironmentSessionService.AttachSession``."""

    kind: Literal["output", "status", "history_gap"]
    output: SessionOutputChunk | None = None
    session: SandboxSession | None = None
    history_gap: SessionOutputGap | None = None


def _program_status_from_proto(status: ProtoProgramStatus) -> SessionProgramStatus:
    return SessionProgramStatus(
        state=_PROGRAM_STATUS_STATE_NAMES.get(status.state, "unspecified"),
        app=status.app,
        kind=status.kind,
        title=status.title,
        message=status.message,
        updated_at=_format_timestamp(status.updated_at) if status.HasField("updated_at") else None,
    )


def _session_from_proto(session: ProtoEnvironmentSession) -> SandboxSession:
    return SandboxSession(
        session_id=session.session_id,
        state=_SESSION_STATE_NAMES.get(session.state, "unspecified"),
        command=list(session.command),
        working_dir=session.working_dir,
        pty=session.pty,
        exit_code=session.exit_code if session.HasField("exit_code") else None,
        output_start_offset=session.output_start_offset,
        output_end_offset=session.output_end_offset,
        status_message=session.status_message,
        name=session.name,
        created_at=_format_timestamp(session.created_at) if session.HasField("created_at") else None,
        started_at=_format_timestamp(session.started_at) if session.HasField("started_at") else None,
        finished_at=_format_timestamp(session.finished_at) if session.HasField("finished_at") else None,
        parent_session_id=(
            session.parent_session_id if session.HasField("parent_session_id") else None
        ),
        cleanup_unknown=session.cleanup_unknown,
        launch_generation=session.launch_generation,
        end_after_detached_seconds=session.end_after_detached_seconds,
        input_end_offset=(
            session.input_end_offset if session.HasField("input_end_offset") else None
        ),
        program_status=(
            _program_status_from_proto(session.program_status)
            if session.HasField("program_status")
            else None
        ),
    )


def _chunk_from_proto(chunk: ProtoOutputChunk) -> SessionOutputChunk:
    raw = bytes(chunk.data)
    return SessionOutputChunk(
        offset=chunk.offset,
        next_offset=chunk.next_offset,
        stream=_OUTPUT_STREAM_NAMES.get(chunk.stream, "unspecified"),
        data=raw,
        text=raw.decode("utf-8", errors="replace"),
    )


def _output_page_from_proto(response: ReadSessionOutputResponse) -> SessionOutputPage:
    return SessionOutputPage(
        chunks=[_chunk_from_proto(chunk) for chunk in response.chunks],
        next_offset=response.next_offset,
        eof=response.eof,
        retained_start_offset=response.retained_start_offset,
        history_gap=response.history_gap,
    )


class SessionAttachment:
    """Bidirectional streaming attachment to a durable session.

    Frames queued via ``send_input``, ``send_input_at``, ``resize``, and
    ``detach`` are streamed over ``EnvironmentSessionService.AttachSession``.
    Iterating yields ``SessionAttachEvent`` items (``output``, ``status``, or
    ``history_gap``).
    """

    def __init__(
        self,
        context: ConnectContext,
        sessions_client: EnvironmentSessionServiceClientSync,
        environment_id: str,
        session_id: str,
        *,
        output_offset: int = 0,
        input_stream: str = "",
        input_offset: int = 0,
        timeout: float | None = None,
    ) -> None:
        self._context = context
        self._sessions = sessions_client
        self._environment_id = environment_id
        self.session_id = _validate_session_id(session_id)
        validated_output_offset = _validate_non_negative_int(output_offset, "output_offset")
        validated_input_offset = _validate_non_negative_int(input_offset, "input_offset")
        if not isinstance(input_stream, str):
            raise ValueError("codewire: input_stream must be a string")
        self._timeout_ms = (
            math.ceil(_validate_positive_seconds(timeout, "timeout") * 1000)
            if timeout is not None
            else None
        )
        self._queue: queue.Queue[AttachSessionRequest | None] = queue.Queue()
        self._lock = threading.Lock()
        self._detached = False
        self._started = False
        self._stream: Iterator[object] | None = None
        self._latest_session: SandboxSession | None = None
        self._last_output_offset = validated_output_offset

        self._queue.put(
            AttachSessionRequest(
                open=AttachSessionOpen(
                    org_id=self._context.resolve_org_id(),
                    environment_id=self._environment_id,
                    session_id=self.session_id,
                    output_offset=validated_output_offset,
                    input_stream=input_stream,
                    input_offset=validated_input_offset,
                )
            )
        )

    @property
    def latest_session(self) -> SandboxSession | None:
        """Latest ``SandboxSession`` received on a ``status`` event, if any."""
        return self._latest_session

    @property
    def last_output_offset(self) -> int:
        """Most recent output cursor observed on this attachment."""
        return self._last_output_offset

    def send_input(self, data: str | bytes) -> None:
        """Queue stdin/PTY bytes on the attach stream."""
        payload = _validate_input_payload(data)
        with self._lock:
            if self._detached:
                raise RuntimeError("codewire: cannot send input after detach")
            self._queue.put(AttachSessionRequest(stdin=payload))

    def send_input_at(self, data: str | bytes, offset: int) -> None:
        """Queue idempotent input at ``offset`` in the opened ``input_stream``."""
        payload = _validate_input_payload(data)
        valid_offset = _validate_non_negative_int(offset, "offset")
        with self._lock:
            if self._detached:
                raise RuntimeError("codewire: cannot send input after detach")
            self._queue.put(
                AttachSessionRequest(
                    stdin_at=AttachSessionInput(data=payload, offset=valid_offset)
                )
            )

    def resize(self, cols: int, rows: int) -> None:
        """Queue a PTY resize frame on the attach stream."""
        valid_cols = _validate_positive_int(cols, "cols")
        valid_rows = _validate_positive_int(rows, "rows")
        with self._lock:
            if self._detached:
                raise RuntimeError("codewire: cannot resize after detach")
            self._queue.put(
                AttachSessionRequest(
                    resize=AttachSessionResize(columns=valid_cols, rows=valid_rows)
                )
            )

    def detach(self) -> None:
        """Send a detach frame and finish the outbound request stream."""
        with self._lock:
            if self._detached:
                return
            self._detached = True
            self._queue.put(AttachSessionRequest(detach=Empty()))
            self._queue.put(None)

    def close(self) -> None:
        """Detach and close the underlying stream if open."""
        self.detach()
        stream = self._stream
        if stream is not None:
            close = getattr(stream, "close", None)
            if callable(close):
                close()

    def _requests(self) -> Iterator[AttachSessionRequest]:
        while True:
            item = self._queue.get()
            if item is None:
                return
            yield item

    def __iter__(self) -> Iterator[SessionAttachEvent]:
        with self._lock:
            if self._started:
                raise RuntimeError("codewire: SessionAttachment can only be iterated once")
            self._started = True
        stream = self._context.bidi_stream(
            self._sessions.attach_session,
            self._requests(),
            timeout_ms=self._timeout_ms,
        )
        self._stream = stream
        for response in stream:
            kind = response.WhichOneof("event")
            if kind == "output":
                chunk = _chunk_from_proto(response.output)
                self._last_output_offset = chunk.next_offset
                yield SessionAttachEvent(kind="output", output=chunk)
            elif kind == "status":
                if response.status.HasField("session"):
                    session = _session_from_proto(response.status.session)
                    self._latest_session = session
                    yield SessionAttachEvent(kind="status", session=session)
            elif kind == "history_gap":
                gap = SessionOutputGap(
                    requested_offset=response.history_gap.requested_offset,
                    retained_start_offset=response.history_gap.retained_start_offset,
                )
                self._last_output_offset = gap.retained_start_offset
                yield SessionAttachEvent(kind="history_gap", history_gap=gap)

    def __enter__(self) -> SessionAttachment:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class SessionHandle:
    """Handle to a durable managed session inside a ``Sandbox``."""

    def __init__(self, sessions: SandboxSessions, session: SandboxSession) -> None:
        self._sessions = sessions
        self._session = session

    @property
    def session(self) -> SandboxSession:
        """Latest cached ``SandboxSession`` snapshot for this handle."""
        return self._session

    @property
    def session_id(self) -> str:
        return self._session.session_id

    @property
    def id(self) -> str:
        """Alias for ``session_id``."""
        return self._session.session_id

    @property
    def name(self) -> str:
        return self._session.name

    @property
    def command(self) -> list[str]:
        return list(self._session.command)

    def refresh(self) -> SandboxSession:
        """Reload and return the latest ``SandboxSession`` metadata."""
        self._session = self._sessions.get(self.session_id)
        return self._session

    def get(self) -> SandboxSession:
        """Alias for ``refresh()``."""
        return self.refresh()

    def status(self) -> SandboxSession:
        """Alias for ``refresh()``."""
        return self.refresh()

    def stop(self) -> SandboxSession:
        """Stop this session and return the updated snapshot."""
        self._session = self._sessions.stop(self.session_id)
        return self._session

    def restart(self, *, expected_launch_generation: int | None = None) -> SandboxSession:
        """Restart this session via ``RestartSession`` and return the updated snapshot."""
        self._session = self._sessions.restart(
            self.session_id,
            expected_launch_generation=expected_launch_generation,
        )
        return self._session

    def send_input(self, data: str | bytes) -> None:
        """Write UTF-8 text or bytes to this session's stdin or PTY."""
        self._sessions.send_input(self.session_id, data)

    def read_output(
        self,
        *,
        offset: int = 0,
        max_bytes: int | None = None,
        limit: int | None = None,
        allow_history_gap: bool = False,
    ) -> SessionOutputPage:
        """Read retained output chunks starting from ``offset``."""
        return self._sessions.read_output(
            self.session_id,
            offset=offset,
            max_bytes=max_bytes,
            limit=limit,
            allow_history_gap=allow_history_gap,
        )

    def attach(
        self,
        *,
        output_offset: int = 0,
        input_stream: str = "",
        input_offset: int = 0,
        timeout: float | None = None,
    ) -> SessionAttachment:
        """Open a bidirectional ``AttachSession`` stream to this session."""
        return self._sessions.attach(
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
    ) -> SandboxSession:
        """Poll until this session reaches a terminal state and return it."""
        self._session = self._sessions.wait(
            self.session_id,
            timeout=timeout,
            poll_interval=poll_interval,
        )
        return self._session

    def __repr__(self) -> str:
        return f"<SessionHandle session_id={self.session_id!r} state={self._session.state!r}>"


class SandboxSessions:
    """First-class managed run / durable session namespace on a ``Sandbox``."""

    def __init__(self, context: ConnectContext, environment_id: str) -> None:
        self._context = context
        self._environment_id = environment_id
        self._sessions = context.transport.client(EnvironmentSessionServiceClientSync)

    def launch(
        self,
        command: str | Sequence[str] | None = None,
        *,
        cwd: str | None = None,
        working_dir: str | None = None,
        env: Mapping[str, str] | None = None,
        pty: bool = False,
        term: str | None = None,
        cols: int | None = None,
        columns: int | None = None,
        rows: int | None = None,
        name: str | None = None,
        parent_session_id: str | None = None,
        end_after_detached_seconds: int | None = None,
    ) -> SessionHandle:
        """Launch a durable managed session and return a ``SessionHandle``."""
        if cwd is not None and working_dir is not None:
            raise ValueError("codewire: set either cwd or working_dir, not both")
        if cols is not None and columns is not None:
            raise ValueError("codewire: set either cols or columns, not both")
        if command is None:
            if not pty:
                raise ValueError("codewire: command is required when pty is False")
            argv: list[str] = []
        else:
            argv = _normalize_command(command)

        request = _build_launch_request(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            argv=argv,
            working_dir=working_dir if working_dir is not None else cwd,
            env=env,
            pty=pty,
            term=term,
            columns=columns if columns is not None else cols,
            rows=rows,
            name=name,
            parent_session_id=parent_session_id,
            end_after_detached_seconds=end_after_detached_seconds,
        )
        response = self._context.unary(self._sessions.launch_session, request)
        if not response.HasField("session"):
            raise RuntimeError("launch session response omitted session")
        return SessionHandle(self, _session_from_proto(response.session))

    def run(
        self,
        command: str | Sequence[str] | None = None,
        *,
        cwd: str | None = None,
        working_dir: str | None = None,
        env: Mapping[str, str] | None = None,
        pty: bool = False,
        term: str | None = None,
        cols: int | None = None,
        columns: int | None = None,
        rows: int | None = None,
        name: str | None = None,
        parent_session_id: str | None = None,
        end_after_detached_seconds: int | None = None,
    ) -> SessionHandle:
        """Alias for ``launch(...)``."""
        return self.launch(
            command,
            cwd=cwd,
            working_dir=working_dir,
            env=env,
            pty=pty,
            term=term,
            cols=cols,
            columns=columns,
            rows=rows,
            name=name,
            parent_session_id=parent_session_id,
            end_after_detached_seconds=end_after_detached_seconds,
        )

    def list(self) -> list[SandboxSession]:
        """List all durable sessions in this Sandbox."""
        response = self._context.unary(
            self._sessions.list_sessions,
            ListSessionsRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
            ),
        )
        return [_session_from_proto(session) for session in response.sessions]

    def get(self, session_id: str) -> SandboxSession:
        """Fetch full metadata for one durable session by ID."""
        valid_id = _validate_session_id(session_id)
        response = self._context.unary(
            self._sessions.get_session,
            GetSessionRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                session_id=valid_id,
            ),
        )
        if not response.HasField("session"):
            raise RuntimeError("session response omitted session")
        return _session_from_proto(response.session)

    def handle(self, session_id: str) -> SessionHandle:
        """Fetch an existing session and return a ``SessionHandle`` for it."""
        return SessionHandle(self, self.get(session_id))

    def stop(self, session_id: str) -> SandboxSession:
        """Stop a running durable session and return its updated record."""
        valid_id = _validate_session_id(session_id)
        response = self._context.unary(
            self._sessions.stop_session,
            StopSessionRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                session_id=valid_id,
            ),
        )
        if not response.HasField("session"):
            raise RuntimeError("stop session response omitted session")
        return _session_from_proto(response.session)

    def restart(
        self,
        session_id: str,
        *,
        expected_launch_generation: int | None = None,
    ) -> SandboxSession:
        """Restart a durable session via ``RestartSession``."""
        valid_id = _validate_session_id(session_id)
        request = RestartSessionRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            session_id=valid_id,
        )
        if expected_launch_generation is not None:
            request.expected_launch_generation = _validate_positive_uint64(
                expected_launch_generation, "expected_launch_generation"
            )
        response = self._context.unary(self._sessions.restart_session, request)
        if not response.HasField("session"):
            raise RuntimeError("restart session response omitted session")
        return _session_from_proto(response.session)

    def send_input(self, session_id: str, data: str | bytes) -> None:
        """Write UTF-8 text or raw bytes to a session's stdin or PTY."""
        valid_id = _validate_session_id(session_id)
        payload = _validate_input_payload(data)
        self._context.unary(
            self._sessions.send_session_input,
            SendSessionInputRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                session_id=valid_id,
                data=payload,
            ),
        )

    def read_output(
        self,
        session_id: str,
        *,
        offset: int = 0,
        max_bytes: int | None = None,
        limit: int | None = None,
        allow_history_gap: bool = False,
    ) -> SessionOutputPage:
        """Read retained output chunks starting from ``offset``."""
        valid_id = _validate_session_id(session_id)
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
                session_id=valid_id,
                offset=valid_offset,
                limit=effective_limit,
                allow_history_gap=bool(allow_history_gap),
            ),
        )
        return _output_page_from_proto(response)

    def attach(
        self,
        session_id: str,
        *,
        output_offset: int = 0,
        input_stream: str = "",
        input_offset: int = 0,
        timeout: float | None = None,
    ) -> SessionAttachment:
        """Open a bidirectional ``AttachSession`` stream to ``session_id``."""
        return SessionAttachment(
            self._context,
            self._sessions,
            self._environment_id,
            session_id,
            output_offset=output_offset,
            input_stream=input_stream,
            input_offset=input_offset,
            timeout=timeout,
        )

    def wait(
        self,
        session_id: str,
        *,
        timeout: float | None = None,
        poll_interval: float = _DEFAULT_POLL_INTERVAL,
    ) -> SandboxSession:
        """Poll until ``session_id`` reaches a terminal state and return it."""
        valid_id = _validate_session_id(session_id)
        valid_interval = _validate_positive_seconds(poll_interval, "poll_interval")
        deadline = (
            time.monotonic() + _validate_positive_seconds(timeout, "timeout")
            if timeout is not None
            else None
        )
        while True:
            session = self.get(valid_id)
            if session.state in _TERMINAL_SESSION_STATES:
                return session
            if deadline is not None and time.monotonic() >= deadline:
                raise CodewireTimeoutError(
                    f"session {valid_id} did not finish within {timeout}s",
                    reason="TIMEOUT",
                )
            time.sleep(valid_interval)
