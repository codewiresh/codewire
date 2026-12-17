"""Unit tests for managed run / durable session APIs (EnvironmentSessionService)."""

from __future__ import annotations

import unittest

import httpx
from connectrpc.code import Code
from connectrpc.errors import ConnectError, ErrorDetail
from google.protobuf.timestamp_pb2 import Timestamp
from google.rpc.error_details_pb2 import BadRequest, ErrorInfo
from protobuf.wkt import Any as ConnectAny

import codewire
from codewire import (
    Codewire,
    CodewireError,
    EnvironmentSession,
    NotFoundError,
    PermissionDeniedError,
    Sandbox,
    SandboxSession,
    SandboxSessions,
    SessionAttachEvent,
    SessionAttachment,
    SessionHandle,
    SessionOutputGap,
    SessionProgramStatus,
    TimeoutError as CodewireTimeoutError,
)
from codewire import _convert
from codewire.v1 import (
    environment_pb2 as env_pb,
    environment_session_pb2 as sess_pb,
)
from codewire.v1.environment_connect import EnvironmentServiceWSGIApplication
from codewire.v1.environment_session_connect import (
    EnvironmentSessionServiceWSGIApplication,
)


def _ts(iso: str = "2026-12-06T12:00:00Z") -> Timestamp:
    ts = Timestamp()
    ts.FromJsonString(iso)
    return ts


def _error_info_detail(reason: str, request_id: str = "req_1") -> ErrorDetail:
    info = ErrorInfo(
        reason=reason,
        domain="codewire.sh",
        metadata={"request_id": request_id},
    )
    return ErrorDetail(
        ConnectAny(
            type_url="type.googleapis.com/google.rpc.ErrorInfo",
            value=info.SerializeToString(),
        )
    )


def _bad_request_detail(field: str, description: str) -> ErrorDetail:
    br = BadRequest(
        field_violations=[BadRequest.FieldViolation(field=field, description=description)]
    )
    return ErrorDetail(
        ConnectAny(
            type_url="type.googleapis.com/google.rpc.BadRequest",
            value=br.SerializeToString(),
        )
    )


class _ManagedSessionHarness:
    """In-process Connect EnvironmentSessionService + EnvironmentService harness."""

    def __init__(self) -> None:
        self.session_counter = 0
        self.sessions: dict[str, dict] = {}
        self.launch_requests: list[sess_pb.LaunchSessionRequest] = []
        self.restart_requests: list[sess_pb.RestartSessionRequest] = []
        self.read_requests: list[sess_pb.ReadSessionOutputRequest] = []
        self.attach_frames: list[sess_pb.AttachSessionRequest] = []

    def __getattr__(self, name):
        def unimplemented(*args, **kwargs):
            raise ConnectError(Code.UNIMPLEMENTED, f"unused method {name}")
        return unimplemented

    def get_environment(self, request, ctx):
        return env_pb.GetEnvironmentResponse(
            environment=env_pb.Environment(
                id=request.environment_id,
                org_id="org_1",
                created_by="user_1",
                type="sandbox",
                name="my-sandbox",
                state=env_pb.ENVIRONMENT_STATE_RUNNING,
                desired_state=env_pb.DESIRED_STATE_STARTED,
                isolation_tier=env_pb.ISOLATION_TIER_STANDARD,
                visibility=env_pb.ENVIRONMENT_VISIBILITY_ORGANIZATION,
                state_changed_at=_ts(),
                created_at=_ts(),
                cpu_millicores=2000,
                memory_mb=4096,
                disk_gb=20,
                source_selection=_convert.environment_source_selection_from_dict({}),
            )
        )

    def launch_session(self, request: sess_pb.LaunchSessionRequest, ctx):
        self.launch_requests.append(request)
        if request.name == "duplicate-name":
            raise ConnectError(
                Code.ALREADY_EXISTS,
                "session name already exists",
                details=[_error_info_detail("SESSION_NAME_EXISTS")],
            )
        if request.name == "invalid-name":
            raise ConnectError(
                Code.INVALID_ARGUMENT,
                "invalid session name",
                details=[_bad_request_detail("name", "must start with alphanumeric")],
            )
        self.session_counter += 1
        sid = f"sess_{self.session_counter}"
        stream = (
            sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY
            if request.pty
            else sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT
        )
        record = {
            "id": sid,
            "name": request.name,
            "state": sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING,
            "command": list(request.command),
            "working_dir": request.working_dir,
            "pty": request.pty,
            "term": request.term,
            "columns": request.columns,
            "rows": request.rows,
            "env": dict(request.env),
            "created_at": _ts("2026-12-06T12:00:00Z"),
            "started_at": _ts("2026-12-06T12:00:01Z"),
            "finished_at": None,
            "exit_code": None,
            "output_start_offset": 0,
            "status_message": "running",
            "parent_session_id": (
                request.parent_session_id if request.HasField("parent_session_id") else None
            ),
            "cleanup_unknown": False,
            "launch_generation": 1,
            "end_after_detached_seconds": request.end_after_detached_seconds,
            "input_end_offset": None,
            "program_status": None,
            "chunks": [(0, stream, b"boot\n")],
            "polls": 0,
        }
        self.sessions[sid] = record
        return sess_pb.LaunchSessionResponse(session=self._proto_session(record))

    def list_sessions(self, request: sess_pb.ListSessionsRequest, ctx):
        return sess_pb.ListSessionsResponse(
            sessions=[self._proto_session(rec) for rec in self.sessions.values()]
        )

    def get_session(self, request: sess_pb.GetSessionRequest, ctx):
        if request.session_id == "forbidden":
            raise ConnectError(Code.PERMISSION_DENIED, "denied")
        if request.session_id == "timeout":
            raise ConnectError(Code.DEADLINE_EXCEEDED, "timed out")
        rec = self.sessions.get(request.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        rec["polls"] += 1
        if (
            "finish-after-2" in rec["command"]
            and rec["polls"] >= 2
            and rec["state"] == sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING
        ):
            rec["state"] = sess_pb.ENVIRONMENT_SESSION_STATE_EXITED
            rec["exit_code"] = 0
            rec["finished_at"] = _ts("2026-12-06T12:00:05Z")
            rec["status_message"] = "completed"
        return sess_pb.GetSessionResponse(session=self._proto_session(rec))

    def stop_session(self, request: sess_pb.StopSessionRequest, ctx):
        rec = self.sessions.get(request.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        rec["state"] = sess_pb.ENVIRONMENT_SESSION_STATE_STOPPED
        rec["exit_code"] = 143
        rec["finished_at"] = _ts("2026-12-06T12:00:10Z")
        rec["status_message"] = "stopped by caller"
        return sess_pb.StopSessionResponse(session=self._proto_session(rec))

    def restart_session(self, request: sess_pb.RestartSessionRequest, ctx):
        self.restart_requests.append(request)
        rec = self.sessions.get(request.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        if (
            request.HasField("expected_launch_generation")
            and request.expected_launch_generation != rec["launch_generation"]
        ):
            raise ConnectError(
                Code.FAILED_PRECONDITION,
                "launch generation mismatch",
                details=[_error_info_detail("LAUNCH_GENERATION_MISMATCH")],
            )
        rec["launch_generation"] += 1
        rec["state"] = sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING
        rec["exit_code"] = None
        rec["finished_at"] = None
        rec["status_message"] = f"restarted gen {rec['launch_generation']}"
        return sess_pb.RestartSessionResponse(session=self._proto_session(rec))

    def send_session_input(self, request: sess_pb.SendSessionInputRequest, ctx):
        rec = self.sessions.get(request.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        stream = (
            sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY
            if rec["pty"]
            else sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT
        )
        end = self._output_end(rec)
        rec["chunks"].append((end, stream, b"echo:" + bytes(request.data)))
        return sess_pb.SendSessionInputResponse()

    def read_session_output(self, request: sess_pb.ReadSessionOutputRequest, ctx):
        self.read_requests.append(request)
        rec = self.sessions.get(request.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        retained_start = rec["output_start_offset"]
        history_gap = request.offset < retained_start
        if history_gap and not request.allow_history_gap:
            raise ConnectError(
                Code.OUT_OF_RANGE,
                "requested offset precedes retained history",
                details=[_error_info_detail("HISTORY_GAP")],
            )
        effective_offset = max(request.offset, retained_start)
        out = []
        total_bytes = 0
        next_offset = effective_offset
        for start, stream, data in rec["chunks"]:
            end = start + len(data)
            if end <= effective_offset:
                continue
            if request.limit and total_bytes >= request.limit:
                break
            chunk_data = data
            chunk_start = start
            if start < effective_offset:
                trim = effective_offset - start
                chunk_data = data[trim:]
                chunk_start = effective_offset
            if request.limit and total_bytes + len(chunk_data) > request.limit:
                allowed = request.limit - total_bytes
                chunk_data = chunk_data[:allowed]
            chunk_end = chunk_start + len(chunk_data)
            out.append(
                sess_pb.EnvironmentSessionOutputChunk(
                    offset=chunk_start,
                    next_offset=chunk_end,
                    stream=stream,
                    data=chunk_data,
                )
            )
            total_bytes += len(chunk_data)
            next_offset = chunk_end
        eof = (
            rec["state"] != sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING
            and next_offset >= self._output_end(rec)
        )
        return sess_pb.ReadSessionOutputResponse(
            chunks=out,
            next_offset=next_offset,
            eof=eof,
            retained_start_offset=retained_start,
            history_gap=history_gap,
        )

    def attach_session(self, requests, ctx):
        frames = list(requests)
        self.attach_frames.extend(frames)
        if not frames or frames[0].WhichOneof("input") != "open":
            raise ConnectError(Code.INVALID_ARGUMENT, "first frame must be open")
        open_frame = frames[0].open
        if open_frame.session_id == "forbidden":
            raise ConnectError(Code.PERMISSION_DENIED, "attach denied")
        rec = self.sessions.get(open_frame.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")

        retained_start = rec["output_start_offset"]
        if open_frame.output_offset < retained_start:
            yield sess_pb.AttachSessionResponse(
                history_gap=sess_pb.EnvironmentSessionOutputGap(
                    requested_offset=open_frame.output_offset,
                    retained_start_offset=retained_start,
                )
            )

        if open_frame.input_stream:
            rec["input_end_offset"] = open_frame.input_offset

        for frame in frames[1:]:
            kind = frame.WhichOneof("input")
            if kind == "resize":
                rec["columns"] = frame.resize.columns
                rec["rows"] = frame.resize.rows
            elif kind == "stdin":
                end = self._output_end(rec)
                stream = (
                    sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY
                    if rec["pty"]
                    else sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT
                )
                rec["chunks"].append((end, stream, b"att:" + bytes(frame.stdin)))
            elif kind == "stdin_at":
                end = self._output_end(rec)
                stream = (
                    sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY
                    if rec["pty"]
                    else sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT
                )
                rec["chunks"].append((end, stream, b"att_at:" + bytes(frame.stdin_at.data)))
                rec["input_end_offset"] = frame.stdin_at.offset + len(frame.stdin_at.data)

        yield sess_pb.AttachSessionResponse(
            status=sess_pb.AttachSessionStatus(session=self._proto_session(rec))
        )
        effective_offset = max(open_frame.output_offset, retained_start)
        for start, stream, data in rec["chunks"]:
            end = start + len(data)
            if end <= effective_offset:
                continue
            yield sess_pb.AttachSessionResponse(
                output=sess_pb.EnvironmentSessionOutputChunk(
                    offset=start,
                    next_offset=end,
                    stream=stream,
                    data=data,
                )
            )

    @staticmethod
    def _output_end(rec: dict) -> int:
        if not rec["chunks"]:
            return rec["output_start_offset"]
        last_start, _, last_data = rec["chunks"][-1]
        return last_start + len(last_data)

    def _proto_session(self, rec: dict) -> sess_pb.EnvironmentSession:
        msg = sess_pb.EnvironmentSession(
            session_id=rec["id"],
            name=rec["name"],
            state=rec["state"],
            command=rec["command"],
            working_dir=rec["working_dir"],
            pty=rec["pty"],
            created_at=rec["created_at"],
            started_at=rec["started_at"],
            output_start_offset=rec["output_start_offset"],
            output_end_offset=self._output_end(rec),
            status_message=rec["status_message"],
            cleanup_unknown=rec["cleanup_unknown"],
            launch_generation=rec["launch_generation"],
            end_after_detached_seconds=rec["end_after_detached_seconds"],
        )
        if rec["finished_at"] is not None:
            msg.finished_at.CopyFrom(rec["finished_at"])
        if rec["exit_code"] is not None:
            msg.exit_code = rec["exit_code"]
        if rec["parent_session_id"] is not None:
            msg.parent_session_id = rec["parent_session_id"]
        if rec["input_end_offset"] is not None:
            msg.input_end_offset = rec["input_end_offset"]
        if rec["program_status"] is not None:
            msg.program_status.CopyFrom(rec["program_status"])
        return msg

    def wsgi_app(self):
        apps = [
            EnvironmentServiceWSGIApplication(self),
            EnvironmentSessionServiceWSGIApplication(self),
        ]

        def app(environ, start_response):
            path = environ.get("PATH_INFO", "")
            for candidate in apps:
                if path.startswith(candidate.path + "/"):
                    return candidate(environ, start_response)
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"not found"]

        return app


class ManagedSessionsTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = _ManagedSessionHarness()
        self.http = httpx.Client(transport=httpx.WSGITransport(app=self.harness.wsgi_app()))
        self.cw = Codewire(
            api_key="synthetic-test-key",
            organization_id="org_1",
            api_url="https://sdk.example.test",
            http_client=self.http,
        )
        self.sb = Sandbox.get("sb_1", client=self.cw)

    def tearDown(self) -> None:
        self.cw.close()
        self.http.close()

    def test_exports_and_proto_field_coverage(self) -> None:
        self.assertIs(EnvironmentSession, SandboxSession)
        for name in (
            "SandboxSessions",
            "SessionHandle",
            "SessionAttachment",
            "SessionAttachEvent",
            "SessionOutputGap",
            "SessionProgramStatus",
            "EnvironmentSession",
            "SandboxSession",
        ):
            self.assertIn(name, codewire.__all__)
            self.assertTrue(hasattr(codewire, name))

        # Guard against proto drift on EnvironmentSession, ProgramStatus, and LaunchSessionRequest.
        self.assertEqual(
            {f.name for f in sess_pb.EnvironmentSession.DESCRIPTOR.fields},
            {
                "session_id",
                "state",
                "command",
                "working_dir",
                "pty",
                "created_at",
                "started_at",
                "finished_at",
                "exit_code",
                "output_end_offset",
                "status_message",
                "output_start_offset",
                "name",
                "parent_session_id",
                "cleanup_unknown",
                "launch_generation",
                "end_after_detached_seconds",
                "input_end_offset",
                "program_status",
            },
        )
        self.assertEqual(
            {f.name for f in sess_pb.EnvironmentSessionProgramStatus.DESCRIPTOR.fields},
            {"state", "app", "kind", "title", "message", "updated_at"},
        )
        self.assertEqual(
            {f.name for f in sess_pb.LaunchSessionRequest.DESCRIPTOR.fields},
            {
                "org_id",
                "environment_id",
                "command",
                "working_dir",
                "env",
                "pty",
                "term",
                "columns",
                "rows",
                "name",
                "parent_session_id",
                "end_after_detached_seconds",
            },
        )

    def test_launch_run_list_get_and_full_metadata(self) -> None:
        self.assertIsInstance(self.sb.sessions, SandboxSessions)

        # Full LaunchSessionRequest options via launch()
        parent = self.sb.sessions.launch(
            ["python3", "-u", "server.py"],
            working_dir="/workspace/app",
            env={"PORT": "8080", "MODE": "dev"},
            pty=True,
            term="xterm-256color",
            columns=120,
            rows=40,
            name="api-server",
            end_after_detached_seconds=3600,
        )
        self.assertIsInstance(parent, SessionHandle)
        self.assertEqual(parent.session_id, "sess_1")
        self.assertEqual(parent.id, "sess_1")
        self.assertEqual(parent.name, "api-server")
        self.assertEqual(parent.command, ["python3", "-u", "server.py"])

        req = self.harness.launch_requests[-1]
        self.assertEqual(req.org_id, "org_1")
        self.assertEqual(req.environment_id, "sb_1")
        self.assertEqual(list(req.command), ["python3", "-u", "server.py"])
        self.assertEqual(req.working_dir, "/workspace/app")
        self.assertEqual(dict(req.env), {"PORT": "8080", "MODE": "dev"})
        self.assertTrue(req.pty)
        self.assertEqual(req.term, "xterm-256color")
        self.assertEqual(req.columns, 120)
        self.assertEqual(req.rows, 40)
        self.assertEqual(req.name, "api-server")
        self.assertFalse(req.HasField("parent_session_id"))
        self.assertEqual(req.end_after_detached_seconds, 3600)

        # Launch child via run() alias using cwd + cols + parent_session_id
        child = self.sb.sessions.run(
            "echo child",
            cwd="/workspace",
            cols=90,
            rows=30,
            name="child-worker",
            parent_session_id=parent.session_id,
            end_after_detached_seconds=60,
        )
        child_req = self.harness.launch_requests[-1]
        self.assertEqual(list(child_req.command), ["/bin/sh", "-c", "echo child"])
        self.assertEqual(child_req.working_dir, "/workspace")
        self.assertEqual(child_req.columns, 90)
        self.assertEqual(child_req.rows, 30)
        self.assertTrue(child_req.HasField("parent_session_id"))
        self.assertEqual(child_req.parent_session_id, parent.session_id)
        self.assertEqual(child_req.end_after_detached_seconds, 60)

        # Populate every rich metadata field including OSC 7501 program_status
        rec = self.harness.sessions[child.session_id]
        rec["cleanup_unknown"] = True
        rec["input_end_offset"] = 42
        rec["output_start_offset"] = 2
        rec["program_status"] = sess_pb.EnvironmentSessionProgramStatus(
            state=sess_pb.ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_WORKING,
            app="codex",
            kind="task",
            title="Running tests",
            message="step 2/3",
            updated_at=_ts("2026-12-06T12:00:03Z"),
        )

        fetched = self.sb.sessions.get(child.session_id)
        self.assertIsInstance(fetched, EnvironmentSession)
        self.assertEqual(fetched.session_id, child.session_id)
        self.assertEqual(fetched.id, child.session_id)
        self.assertEqual(fetched.name, "child-worker")
        self.assertEqual(fetched.state, "running")
        self.assertEqual(fetched.command, ["/bin/sh", "-c", "echo child"])
        self.assertEqual(fetched.working_dir, "/workspace")
        self.assertFalse(fetched.pty)
        self.assertEqual(fetched.created_at, "2026-12-06T12:00:00Z")
        self.assertEqual(fetched.started_at, "2026-12-06T12:00:01Z")
        self.assertIsNone(fetched.finished_at)
        self.assertIsNone(fetched.exit_code)
        self.assertEqual(fetched.output_start_offset, 2)
        self.assertEqual(fetched.output_end_offset, 5)
        self.assertEqual(fetched.status_message, "running")
        self.assertEqual(fetched.parent_session_id, parent.session_id)
        self.assertTrue(fetched.cleanup_unknown)
        self.assertEqual(fetched.launch_generation, 1)
        self.assertEqual(fetched.end_after_detached_seconds, 60)
        self.assertEqual(fetched.input_end_offset, 42)
        self.assertEqual(
            fetched.program_status,
            SessionProgramStatus(
                state="working",
                app="codex",
                kind="task",
                title="Running tests",
                message="step 2/3",
                updated_at="2026-12-06T12:00:03Z",
            ),
        )

        # handle.refresh() / handle.get() and sessions.list() / sessions.handle()
        self.assertEqual(child.refresh(), fetched)
        self.assertEqual(child.get(), fetched)
        self.assertEqual(child.session, fetched)

        listed = self.sb.sessions.list()
        self.assertEqual([s.session_id for s in listed], [parent.session_id, child.session_id])

        existing_handle = self.sb.sessions.handle(parent.session_id)
        self.assertEqual(existing_handle.session_id, parent.session_id)
        self.assertEqual(existing_handle.name, "api-server")

        # PTY launch with command=None starts default shell
        default_pty = self.sb.sessions.launch(pty=True, cols=80, rows=24)
        self.assertEqual(list(self.harness.launch_requests[-1].command), [])
        self.assertTrue(default_pty.session.pty)

    def test_stop_restart_and_generation_cas(self) -> None:
        handle = self.sb.sessions.launch(["worker"], name="svc")
        self.assertEqual(handle.session.launch_generation, 1)

        stopped = handle.stop()
        self.assertEqual(stopped.state, "stopped")
        self.assertEqual(stopped.exit_code, 143)
        self.assertEqual(stopped.finished_at, "2026-12-06T12:00:10Z")
        self.assertEqual(handle.session.state, "stopped")

        # Restart without expected_launch_generation
        restarted = handle.restart()
        self.assertEqual(restarted.state, "running")
        self.assertEqual(restarted.launch_generation, 2)
        self.assertIsNone(restarted.exit_code)
        self.assertFalse(self.harness.restart_requests[-1].HasField("expected_launch_generation"))

        # Restart via namespace with matching expected_launch_generation
        restarted2 = self.sb.sessions.restart(handle.session_id, expected_launch_generation=2)
        self.assertEqual(restarted2.launch_generation, 3)
        self.assertTrue(self.harness.restart_requests[-1].HasField("expected_launch_generation"))
        self.assertEqual(self.harness.restart_requests[-1].expected_launch_generation, 2)

        # Stale expected_launch_generation maps FAILED_PRECONDITION -> CodewireError(400)
        with self.assertRaises(CodewireError) as err:
            self.sb.sessions.restart(handle.session_id, expected_launch_generation=1)
        self.assertEqual(err.exception.status, 400)
        self.assertEqual(err.exception.reason, "LAUNCH_GENERATION_MISMATCH")

    def test_send_input_and_cursor_output_with_history_gap(self) -> None:
        handle = self.sb.sessions.launch(["cat"])
        handle.send_input("hello\n")
        self.sb.sessions.send_input(handle.session_id, b"world\n")

        # Cursor-based paginated read with max_bytes
        page1 = handle.read_output(offset=0, max_bytes=10)
        self.assertEqual(self.harness.read_requests[-1].limit, 10)
        self.assertEqual(page1.output_start_offset, 0)
        self.assertEqual(page1.output_end_offset, 10)
        self.assertEqual(page1.next_offset, 10)
        self.assertEqual(page1.text, "boot\necho:")
        self.assertEqual(page1.data, b"boot\necho:")
        self.assertFalse(page1.history_gap)
        self.assertFalse(page1.eof)

        page2 = self.sb.sessions.read_output(handle.session_id, offset=page1.next_offset)
        self.assertEqual(page2.text, "hello\necho:world\n")
        self.assertEqual(page2.output_end_offset, 27)

        # Simulate retention pruning earliest bytes
        rec = self.harness.sessions[handle.session_id]
        rec["output_start_offset"] = 10

        # Without allow_history_gap, server rejects with OUT_OF_RANGE
        with self.assertRaises(CodewireError) as gap_err:
            handle.read_output(offset=0)
        self.assertEqual(gap_err.exception.status, 400)
        self.assertEqual(gap_err.exception.reason, "HISTORY_GAP")

        # With allow_history_gap=True, returns gap metadata and retained slice
        recovered = handle.read_output(offset=0, allow_history_gap=True)
        self.assertTrue(recovered.history_gap)
        self.assertEqual(recovered.retained_start_offset, 10)
        self.assertEqual(recovered.output_start_offset, 10)
        self.assertEqual(recovered.output_end_offset, 27)
        self.assertEqual(recovered.text, "hello\necho:world\n")

        # After stop, eof becomes True at end of output
        handle.stop()
        final_page = handle.read_output(offset=recovered.next_offset)
        self.assertTrue(final_page.eof)
        self.assertEqual(final_page.chunks, [])

    def test_attach_streaming_resize_input_status_and_gap(self) -> None:
        handle = self.sb.sessions.launch(["bash"], pty=True, cols=80, rows=24)
        rec = self.harness.sessions[handle.session_id]
        rec["output_start_offset"] = 5
        rec["chunks"] = [(5, sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY, b"prompt$ ")]
        rec["program_status"] = sess_pb.EnvironmentSessionProgramStatus(
            state=sess_pb.ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_IDLE,
            app="shell",
            title="ready",
        )

        with handle.attach(
            output_offset=0,
            input_stream="stream-abc",
            input_offset=10,
            timeout=15,
        ) as att:
            self.assertIsInstance(att, SessionAttachment)
            att.resize(132, 50)
            att.send_input("ls\n")
            att.send_input_at(b"pwd\n", offset=10)
            att.detach()

            with self.assertRaises(RuntimeError):
                att.send_input("too-late")
            with self.assertRaises(RuntimeError):
                att.resize(80, 24)

            events = list(att)
            with self.assertRaises(RuntimeError):
                list(att)

        # Verify outbound frames
        frame_kinds = [f.WhichOneof("input") for f in self.harness.attach_frames]
        self.assertEqual(frame_kinds, ["open", "resize", "stdin", "stdin_at", "detach"])
        self.assertEqual(self.harness.attach_frames[0].open.input_stream, "stream-abc")
        self.assertEqual(self.harness.attach_frames[0].open.input_offset, 10)
        self.assertEqual((rec["columns"], rec["rows"]), (132, 50))

        # Verify inbound events: history_gap, status, output chunks
        self.assertEqual(events[0].kind, "history_gap")
        self.assertEqual(events[0].history_gap, SessionOutputGap(requested_offset=0, retained_start_offset=5))

        self.assertEqual(events[1].kind, "status")
        assert events[1].session is not None
        self.assertEqual(events[1].session.input_end_offset, 14)
        self.assertIsNotNone(events[1].session.program_status)
        assert events[1].session.program_status is not None
        self.assertEqual(events[1].session.program_status.state, "idle")
        self.assertEqual(att.latest_session, events[1].session)

        output_events = [e for e in events if e.kind == "output"]
        self.assertEqual(len(output_events), 3)
        combined = "".join(e.output.text for e in output_events if e.output is not None)
        self.assertEqual(combined, "prompt$ att:ls\natt_at:pwd\n")
        self.assertEqual(att.last_output_offset, output_events[-1].output.next_offset)

    def test_wait_completion_and_timeout(self) -> None:
        handle = self.sb.sessions.launch(["worker", "finish-after-2"])
        done = handle.wait(timeout=5, poll_interval=0.01)
        self.assertEqual(done.state, "exited")
        self.assertEqual(done.exit_code, 0)
        self.assertEqual(done.finished_at, "2026-12-06T12:00:05Z")
        self.assertEqual(handle.session, done)

        stuck = self.sb.sessions.launch(["sleep", "60"])
        with self.assertRaises(CodewireTimeoutError) as err:
            self.sb.sessions.wait(stuck.session_id, timeout=0.03, poll_interval=0.01)
        self.assertEqual(err.exception.reason, "TIMEOUT")

    def test_passthrough_options_on_commands_and_terminal(self) -> None:
        bg = self.sb.commands.run(
            ["worker"],
            background=True,
            cwd="/workspace",
            name="bg-worker",
            parent_session_id="sess_parent_1",
            end_after_detached_seconds=120,
        )
        req = self.harness.launch_requests[-1]
        self.assertEqual(req.name, "bg-worker")
        self.assertTrue(req.HasField("parent_session_id"))
        self.assertEqual(req.parent_session_id, "sess_parent_1")
        self.assertEqual(req.end_after_detached_seconds, 120)
        self.assertEqual(bg.name, "bg-worker")
        self.assertEqual(bg.session.parent_session_id, "sess_parent_1")
        self.assertEqual(bg.session.end_after_detached_seconds, 120)

        restarted = bg.restart(expected_launch_generation=1)
        self.assertEqual(restarted.launch_generation, 2)
        self.assertEqual(bg.session.launch_generation, 2)

        page = bg.read_output(offset=0, max_bytes=4)
        self.assertEqual(page.text, "boot")

        with bg.attach(output_offset=0) as att:
            att.detach()
            events = list(att)
        self.assertTrue(any(e.kind == "status" for e in events))

        # Foreground commands reject background-only session options
        with self.assertRaises(ValueError):
            self.sb.commands.run("echo hi", name="not-allowed")
        with self.assertRaises(ValueError):
            self.sb.commands.run("echo hi", parent_session_id="sess_parent_1")
        with self.assertRaises(ValueError):
            self.sb.commands.run("echo hi", end_after_detached_seconds=60)

        # Terminal pass-through options + restart/metadata
        term = self.sb.terminal.open(
            100,
            30,
            name="pty-child",
            parent_session_id=bg.session_id,
            end_after_detached_seconds=300,
        )
        term_req = self.harness.launch_requests[-1]
        self.assertTrue(term_req.pty)
        self.assertEqual(term_req.name, "pty-child")
        self.assertTrue(term_req.HasField("parent_session_id"))
        self.assertEqual(term_req.parent_session_id, bg.session_id)
        self.assertEqual(term_req.end_after_detached_seconds, 300)
        self.assertEqual(term.name, "pty-child")
        self.assertEqual(term.session.parent_session_id, bg.session_id)
        term_restarted = term.restart()
        self.assertEqual(term_restarted.launch_generation, 2)

    def test_error_mapping_and_validation(self) -> None:
        with self.assertRaises(NotFoundError):
            self.sb.sessions.get("missing")
        with self.assertRaises(PermissionDeniedError):
            self.sb.sessions.get("forbidden")
        with self.assertRaises(CodewireTimeoutError):
            self.sb.sessions.get("timeout")
        with self.assertRaises(CodewireError) as dup:
            self.sb.sessions.launch("echo hi", name="duplicate-name")
        self.assertEqual(dup.exception.status, 409)
        self.assertEqual(dup.exception.reason, "SESSION_NAME_EXISTS")
        with self.assertRaises(CodewireError) as bad:
            self.sb.sessions.launch("echo hi", name="invalid-name")
        self.assertEqual(bad.exception.status, 400)
        self.assertEqual(bad.exception.violations, [{"field": "name", "description": "must start with alphanumeric"}])

        # Attach error mapping
        with self.assertRaises(PermissionDeniedError):
            with self.sb.sessions.attach("forbidden") as att:
                att.detach()
                list(att)

        # Client-side validation
        with self.assertRaises(ValueError):
            self.sb.sessions.launch()  # command required when pty=False
        with self.assertRaises(ValueError):
            self.sb.sessions.launch("echo hi", cwd="/a", working_dir="/b")
        with self.assertRaises(ValueError):
            self.sb.sessions.launch("echo hi", cols=80, columns=100)
        with self.assertRaises(ValueError):
            self.sb.sessions.launch("echo hi", parent_session_id="")
        with self.assertRaises(ValueError):
            self.sb.sessions.launch("echo hi", end_after_detached_seconds=-1)
        with self.assertRaises(ValueError):
            self.sb.sessions.launch("echo hi", end_after_detached_seconds=604_801)
        with self.assertRaises(ValueError):
            self.sb.sessions.launch("echo hi", end_after_detached_seconds=True)
        with self.assertRaises(ValueError):
            self.sb.sessions.get("")
        with self.assertRaises(ValueError):
            self.sb.sessions.restart("sess_1", expected_launch_generation=0)
        with self.assertRaises(ValueError):
            self.sb.sessions.send_input("sess_1", b"")
        with self.assertRaises(ValueError):
            self.sb.sessions.send_input("sess_1", b"x" * 65_537)
        with self.assertRaises(ValueError):
            self.sb.sessions.read_output("sess_1", offset=-1)
        with self.assertRaises(ValueError):
            self.sb.sessions.read_output("sess_1", max_bytes=10, limit=10)


if __name__ == "__main__":
    unittest.main()
