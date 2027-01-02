"""Unit tests for the native Sandbox object over in-process Connect services (#5804)."""

from __future__ import annotations

import unittest

import httpx
from connectrpc.code import Code
from connectrpc.errors import ConnectError, ErrorDetail
from google.protobuf.duration_pb2 import Duration
from google.protobuf.timestamp_pb2 import Timestamp
from google.rpc.error_details_pb2 import ErrorInfo
from protobuf.wkt import Any as ConnectAny

from codewire import (
    Codewire,
    CodewireError,
    CommandExitError,
    NotFoundError,
    PermissionDeniedError,
    Sandbox,
    TimeoutError as CodewireTimeoutError,
)
from codewire import _convert
from codewire.v1 import (
    environment_pb2 as env_pb,
    environment_session_pb2 as sess_pb,
    exec_pb2 as exec_pb,
    file_pb2 as file_pb,
    port_pb2 as port_pb,
    snapshot_pb2 as snap_pb,
)
from codewire.v1.environment_connect import EnvironmentServiceWSGIApplication
from codewire.v1.environment_session_connect import (
    EnvironmentSessionServiceWSGIApplication,
)
from codewire.v1.exec_connect import ExecServiceWSGIApplication
from codewire.v1.file_connect import FileServiceWSGIApplication
from codewire.v1.port_connect import PortServiceWSGIApplication
from codewire.v1.snapshot_connect import SnapshotServiceWSGIApplication


def _ts() -> Timestamp:
    ts = Timestamp()
    ts.FromJsonString("2026-12-06T12:00:00Z")
    return ts


class _SandboxServiceHarness:
    """In-process Connect services backing every native Sandbox operation."""

    def __init__(self) -> None:
        self.create_request: env_pb.CreateEnvironmentRequest | None = None
        self.create_and_exec_calls = 0
        self.create_and_exec_request: env_pb.CreateAndExecRequest | None = None
        self.create_and_exec_timeout_header: str | None = None
        self.create_and_exec_mode = "ok"
        self.list_request: env_pb.ListEnvironmentsRequest | None = None
        self.extend_ttl_seconds = 0
        self.snapshot_name = ""
        self.get_polls = 0
        self.stopped = False
        self.started = False
        self.deleted = False

        self.exec_calls: list[exec_pb.ExecRequest] = []
        self.exec_timeout_headers: list[str | None] = []
        self.stream_exec_calls: list[exec_pb.StreamExecRequest] = []
        self.run_stdin: list[str] = []
        self.run_closed_stdin = False

        self.files: dict[str, bytes] = {"/workspace/hello.txt": b"hello world"}
        self.mkdir_calls: list[tuple[str, bool, int]] = []
        self.remove_calls: list[tuple[str, bool, bool]] = []
        self.ports: dict[int, port_pb.Port] = {}
        self.create_port_calls = 0

        self.session_counter = 0
        self.sessions: dict[str, dict] = {}

    def __getattr__(self, name):
        def unimplemented(*args, **kwargs):
            raise ConnectError(Code.UNIMPLEMENTED, f"unused method {name}")
        return unimplemented

    @staticmethod
    def _env(
        env_id: str = "sb_1",
        *,
        name: str = "my-sandbox",
        state: int = env_pb.ENVIRONMENT_STATE_RUNNING,
        labels: dict[str, str] | None = None,
    ) -> env_pb.Environment:
        return env_pb.Environment(
            id=env_id,
            org_id="org_1",
            created_by="user_1",
            type="sandbox",
            name=name,
            state=state,
            desired_state=env_pb.DESIRED_STATE_STARTED,
            isolation_tier=env_pb.ISOLATION_TIER_STANDARD,
            visibility=env_pb.ENVIRONMENT_VISIBILITY_ORGANIZATION,
            state_changed_at=_ts(),
            created_at=_ts(),
            cpu_millicores=2000,
            memory_mb=4096,
            disk_gb=20,
            source_selection=_convert.environment_source_selection_from_dict({}),
            labels=labels or {},
        )

    # EnvironmentService
    def create_environment(self, request, ctx):
        self.create_request = request
        self.get_polls = 0
        state = (
            env_pb.ENVIRONMENT_STATE_RUNNING
            if request.name == "already-running"
            else env_pb.ENVIRONMENT_STATE_STARTING
        )
        return env_pb.CreateEnvironmentResponse(
            environment=self._env(
                "sb_1",
                name=request.name or "my-sandbox",
                state=state,
                labels=dict(request.labels),
            )
        )

    def create_and_exec(self, request, ctx):
        self.create_and_exec_calls += 1
        self.create_and_exec_request = request
        self.create_and_exec_timeout_header = ctx.request_headers.get(
            "connect-timeout-ms"
        )
        if self.create_and_exec_mode == "unimplemented":
            raise ConnectError(Code.UNIMPLEMENTED, "CreateAndExec is not implemented")
        if (
            self.create_and_exec_mode == "confidential"
            or request.create.isolation_tier == env_pb.ISOLATION_TIER_CONFIDENTIAL
        ):
            raise ConnectError(
                Code.FAILED_PRECONDITION,
                "control-plane exec is disabled for confidential sandboxes",
            )
        exit_code = 7 if self.create_and_exec_mode == "nonzero" else 0
        return env_pb.CreateAndExecResponse(
            create=env_pb.CreateEnvironmentResponse(
                environment=self._env(
                    "sb_cae_1",
                    name=request.create.name or "cae-sandbox",
                    state=env_pb.ENVIRONMENT_STATE_RUNNING,
                    labels=dict(request.create.labels),
                )
            ),
            exec=exec_pb.ExecResponse(
                exit_code=exit_code,
                stdout=b"cae-stdout",
                stderr=b"cae-stderr" if exit_code else b"",
            ),
        )

    def get_environment(self, request, ctx):
        if request.environment_id == "missing":
            raise ConnectError(Code.NOT_FOUND, "environment not found")
        if request.environment_id == "forbidden":
            raise ConnectError(Code.PERMISSION_DENIED, "lacks read:environments")
        if request.environment_id == "timeout":
            raise ConnectError(Code.DEADLINE_EXCEEDED, "deadline exceeded")
        if request.environment_id == "never-ready":
            return env_pb.GetEnvironmentResponse(
                environment=self._env(
                    "never-ready", state=env_pb.ENVIRONMENT_STATE_STARTING
                ),
                poll_interval=Duration(nanos=10_000_000),
            )
        self.get_polls += 1
        state = (
            env_pb.ENVIRONMENT_STATE_RUNNING
            if request.environment_id != "sb_1" or self.get_polls >= 2
            else env_pb.ENVIRONMENT_STATE_STARTING
        )
        return env_pb.GetEnvironmentResponse(
            environment=self._env(
                request.environment_id, state=state, labels={"team": "sdk"}
            ),
            poll_interval=Duration(nanos=10_000_000),
        )

    def list_environments(self, request, ctx):
        self.list_request = request
        return env_pb.ListEnvironmentsResponse(
            environments=[self._env("sb_1", labels={"team": "sdk"})]
        )

    def stop_environment(self, request, ctx):
        self.stopped = True
        return env_pb.StopEnvironmentResponse(status="stopping")

    def start_environment(self, request, ctx):
        self.started = True
        return env_pb.StartEnvironmentResponse(status="starting")

    def delete_environment(self, request, ctx):
        self.deleted = True
        return env_pb.DeleteEnvironmentResponse()

    def extend_environment_ttl(self, request, ctx):
        self.extend_ttl_seconds = request.additional_seconds
        return env_pb.ExtendEnvironmentTtlResponse(status="ttl_extended")

    def update_environment_labels(self, request, ctx):
        return env_pb.UpdateEnvironmentLabelsResponse(labels=dict(request.set))

    # SnapshotService
    def create_snapshot(self, request, ctx):
        self.snapshot_name = request.name
        return snap_pb.CreateSnapshotResponse(
            snapshot=snap_pb.Snapshot(
                id="snap_1",
                org_id=request.org_id,
                name=request.name,
                source_environment_id=request.environment_id,
                state=snap_pb.SNAPSHOT_STATE_CAPTURING,
                created_at=_ts(),
                has_live_checkpoint=True,
                live_checkpoint=snap_pb.SnapshotLiveCheckpoint(
                    memory_bytes=512 * 1024 * 1024,
                    vcpu_count=2,
                    memory_mib=4096,
                    disk_gib=60,
                    restorable_live=True,
                    live_restore_unavailable_reason="",
                ),
            )
        )

    # ExecService
    def exec(self, request, ctx):
        self.exec_calls.append(request)
        self.exec_timeout_headers.append(ctx.request_headers.get("connect-timeout-ms"))
        cmd = list(request.command)
        if len(cmd) >= 3 and cmd[2] == "fail":
            return exec_pb.ExecResponse(exit_code=42, stdout=b"partial\n", stderr=b"boom\n")
        if cmd and cmd[0] == "rm" and cmd[-1] == "/workspace/fail-rm":
            return exec_pb.ExecResponse(exit_code=1, stdout=b"", stderr=b"rm: failed\n")
        return exec_pb.ExecResponse(
            exit_code=0,
            stdout=f"ran:{' '.join(cmd)}".encode("utf-8"),
            stderr=b"",
        )

    def stream_exec(self, request, ctx):
        self.stream_exec_calls.append(request)
        yield exec_pb.StreamExecResponse(stdout=b"line1\n")
        yield exec_pb.StreamExecResponse(stderr=b"warn1\n")
        yield exec_pb.StreamExecResponse(stdout=b"line2\n")
        yield exec_pb.StreamExecResponse(exit_code=0)

    def run(self, requests, ctx):
        cmd: list[str] = []
        for req in requests:
            kind = req.WhichOneof("input")
            if kind == "start":
                cmd = list(req.start.command)
            elif kind == "stdin":
                self.run_stdin.append(bytes(req.stdin).decode("utf-8"))
            elif kind == "close_stdin":
                self.run_closed_stdin = True
        yield exec_pb.RunResponse(
            stdout=f"echo({' '.join(cmd)}):{''.join(self.run_stdin)}".encode("utf-8")
        )
        yield exec_pb.RunResponse(exit_code=0)

    # EnvironmentSessionService
    def launch_session(self, request, ctx):
        self.session_counter += 1
        sid = f"sess_{self.session_counter}"
        stream = (
            sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY
            if request.pty
            else sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT
        )
        record = {
            "id": sid,
            "command": list(request.command),
            "working_dir": request.working_dir,
            "pty": request.pty,
            "cols": request.columns,
            "rows": request.rows,
            "term": request.term,
            "name": request.name,
            "state": sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING,
            "exit_code": None,
            "chunks": [(stream, b"started\n")],
            "polls": 0,
        }
        self.sessions[sid] = record
        return sess_pb.LaunchSessionResponse(session=self._proto_session(record))

    def list_sessions(self, request, ctx):
        return sess_pb.ListSessionsResponse(
            sessions=[self._proto_session(rec) for rec in self.sessions.values()]
        )

    def get_session(self, request, ctx):
        rec = self.sessions.get(request.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        rec["polls"] += 1
        if (
            "finish-soon" in rec["command"]
            and rec["polls"] >= 2
            and rec["state"] == sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING
        ):
            rec["state"] = sess_pb.ENVIRONMENT_SESSION_STATE_EXITED
            rec["exit_code"] = 0
            rec["chunks"].append(
                (sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_STDERR, b"done-err\n")
            )
        return sess_pb.GetSessionResponse(session=self._proto_session(rec))

    def send_session_input(self, request, ctx):
        rec = self.sessions.get(request.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        stream = (
            sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY
            if rec["pty"]
            else sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT
        )
        rec["chunks"].append((stream, b"in:" + bytes(request.data)))
        return sess_pb.SendSessionInputResponse()

    def read_session_output(self, request, ctx):
        rec = self.sessions.get(request.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        cursor = 0
        out = []
        for stream, data in rec["chunks"]:
            nxt = cursor + len(data)
            if cursor >= request.offset:
                out.append(
                    sess_pb.EnvironmentSessionOutputChunk(
                        offset=cursor, next_offset=nxt, stream=stream, data=data
                    )
                )
            cursor = nxt
        return sess_pb.ReadSessionOutputResponse(
            chunks=out,
            next_offset=cursor,
            eof=rec["state"] != sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING,
            retained_start_offset=0,
            history_gap=False,
        )

    def stop_session(self, request, ctx):
        rec = self.sessions.get(request.session_id)
        if rec is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        rec["state"] = sess_pb.ENVIRONMENT_SESSION_STATE_STOPPED
        rec["exit_code"] = 143
        return sess_pb.StopSessionResponse(session=self._proto_session(rec))

    @staticmethod
    def _proto_session(rec: dict) -> sess_pb.EnvironmentSession:
        msg = sess_pb.EnvironmentSession(
            session_id=rec["id"],
            state=rec["state"],
            command=rec["command"],
            working_dir=rec["working_dir"],
            pty=rec["pty"],
            name=rec["name"],
            created_at=_ts(),
            started_at=_ts(),
        )
        if rec["exit_code"] is not None:
            msg.exit_code = rec["exit_code"]
        return msg

    # FileService
    def list_files(self, request, ctx):
        return file_pb.ListFilesResponse(
            entries=[
                file_pb.FileEntry(
                    name=path.rsplit("/", 1)[-1],
                    size=len(data),
                    is_dir=False,
                    mode=0o100644,
                    mod_time=_ts(),
                )
                for path, data in self.files.items()
            ]
        )

    def stat_file(self, request, ctx):
        data = self.files.get(request.path)
        if data is None:
            info = ErrorInfo(reason="FILE_NOT_FOUND", domain="codewire.sh")
            detail = ErrorDetail(
                ConnectAny(
                    type_url="type.googleapis.com/google.rpc.ErrorInfo",
                    value=info.SerializeToString(),
                )
            )
            raise ConnectError(Code.NOT_FOUND, "file not found", details=[detail])
        return file_pb.StatFileResponse(
            entry=file_pb.FileEntry(
                name=request.path.rsplit("/", 1)[-1],
                size=len(data),
                is_dir=False,
                mode=0o100644,
                mod_time=_ts(),
            )
        )

    def download_file(self, request, ctx):
        data = self.files.get(request.path)
        if data is None:
            raise ConnectError(Code.NOT_FOUND, "file not found")
        yield file_pb.DownloadFileResponse(chunk=data)

    def write_files(self, request, ctx):
        written = []
        for entry in request.files:
            content = bytes(entry.content)
            self.files[entry.path] = content
            written.append(
                file_pb.UploadFileResponse(path=entry.path, size=len(content))
            )
        return file_pb.WriteFilesResponse(files=written)

    def mkdir(self, request, ctx):
        self.mkdir_calls.append((request.path, request.parents, request.mode))
        return file_pb.MkdirResponse(path=request.path)

    def remove(self, request, ctx):
        self.remove_calls.append((request.path, request.recursive, request.force))
        if request.path == "/workspace/fail-rm":
            raise ConnectError(Code.PERMISSION_DENIED, "permission denied")
        self.files.pop(request.path, None)
        return file_pb.RemoveResponse()

    # PortService
    def list_ports(self, request, ctx):
        return port_pb.ListPortsResponse(ports=list(self.ports.values()))

    def create_port(self, request, ctx):
        self.create_port_calls += 1
        access = (
            port_pb.PORT_ACCESS_CREATOR
            if request.access == port_pb.PORT_ACCESS_UNSPECIFIED
            else request.access
        )
        created = port_pb.Port(
            id=f"port_{request.port}",
            environment_id=request.environment_id,
            port=request.port,
            label=request.label,
            access=access,
            preview_url=f"https://{request.port}-sb1.preview.example.test",
            created_at=_ts(),
        )
        self.ports[request.port] = created
        return port_pb.CreatePortResponse(port=created)

    def delete_port(self, request, ctx):
        for port_num, rec in list(self.ports.items()):
            if rec.id == request.port_id:
                del self.ports[port_num]
        return port_pb.DeletePortResponse()

    def wsgi_app(self):
        apps = [
            EnvironmentServiceWSGIApplication(self),
            SnapshotServiceWSGIApplication(self),
            ExecServiceWSGIApplication(self),
            EnvironmentSessionServiceWSGIApplication(self),
            FileServiceWSGIApplication(self),
            PortServiceWSGIApplication(self),
        ]

        def app(environ, start_response):
            path = environ.get("PATH_INFO", "")
            for candidate in apps:
                if path.startswith(candidate.path + "/"):
                    return candidate(environ, start_response)
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"not found"]

        return app


class SandboxTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = _SandboxServiceHarness()
        self.http = httpx.Client(transport=httpx.WSGITransport(app=self.harness.wsgi_app()))
        self.cw = Codewire(
            api_key="synthetic-test-key",
            organization_id="org_1",
            api_url="https://sdk.example.test",
            http_client=self.http,
        )

    def tearDown(self) -> None:
        self.cw.close()
        self.http.close()

    def test_create_find_and_lifecycle(self) -> None:
        sb = Sandbox.create(
            client=self.cw,
            image="python:3.12-slim",
            name="native-py",
            env={"APP_ENV": "test"},
            timeout=600,
            resources={"cpu": 2, "memory_mb": 4096, "disk_gb": 20},
            labels={"team": "sdk", "stage": "unit"},
            network_policy="restricted",
            snapshot="snap_base",
            wait_timeout=5,
        )
        self.assertEqual(sb.id, "sb_1")
        self.assertEqual(sb.org_id, "org_1")
        self.assertEqual(sb.state, "running")
        self.assertGreaterEqual(self.harness.get_polls, 2)
        req = self.harness.create_request
        assert req is not None
        self.assertEqual(req.ttl_seconds, 600)
        self.assertEqual(req.network_policy, "restricted")
        self.assertEqual(req.source_snapshot_id, "snap_base")
        self.assertEqual(dict(req.labels), {"team": "sdk", "stage": "unit"})
        self.assertEqual(req.project_spec.image, "python:3.12-slim")
        self.assertEqual(dict(req.project_spec.environment), {"APP_ENV": "test"})
        self.assertEqual(req.project_spec.resources.cpu_millicores, 2000)
        self.assertEqual(req.project_spec.resources.memory_mib, 4096)
        self.assertEqual(req.project_spec.resources.disk_gib, 20)

        unready = Sandbox.create(client=self.cw, image="alpine", wait=False)
        self.assertEqual(unready.state, "starting")
        self.assertEqual(self.harness.get_polls, 0)

        # Standalone Sandbox.get with explicit auth + context manager
        with Sandbox.get(
            "sb_1",
            api_key="synthetic-test-key",
            organization_id="org_1",
            api_url="https://sdk.example.test",
            http_client=self.http,
        ) as fetched:
            self.assertEqual(fetched.id, "sb_1")
            self.assertEqual(fetched.labels, {"team": "sdk"})

        listed = Sandbox.list(client=self.cw, labels={"team": "sdk"}, state="running")
        self.assertEqual(len(listed), 1)
        assert self.harness.list_request is not None
        self.assertEqual(dict(self.harness.list_request.labels), {"team": "sdk"})
        self.assertEqual(self.harness.list_request.state, env_pb.ENVIRONMENT_STATE_RUNNING)

        sb.set_timeout(300)
        self.assertEqual(self.harness.extend_ttl_seconds, 300)

        snap = sb.snapshot("checkpoint-1")
        self.assertEqual(snap.id, "snap_1")
        self.assertEqual(snap.name, "checkpoint-1")
        self.assertEqual(snap.state, "capturing")
        self.assertTrue(snap.has_live_checkpoint)
        assert snap.live_checkpoint is not None
        self.assertEqual(snap.live_checkpoint.memory_bytes, 512 * 1024 * 1024)
        self.assertEqual(snap.live_checkpoint.vcpu_count, 2)
        self.assertEqual(snap.live_checkpoint.memory_mib, 4096)
        self.assertEqual(snap.live_checkpoint.disk_gib, 60)
        self.assertTrue(snap.live_checkpoint.restorable_live)
        self.assertEqual(snap.live_checkpoint.live_restore_unavailable_reason, "")

        labels = sb.update_labels(set={"team": "platform"}, replace=True)
        self.assertEqual(labels, {"team": "platform"})
        self.assertEqual(sb.labels, {"team": "platform"})

        sb.stop()
        sb.start()
        sb.delete()
        self.assertTrue(self.harness.stopped and self.harness.started and self.harness.deleted)

    def test_commands_unary_streaming_stdin_and_background(self) -> None:
        sb = Sandbox.get("sb_1", client=self.cw)

        # Unary shell string (>30s timeout forwards transport deadline) + argv with empty arg
        res = sb.commands.run("echo hi", cwd="/workspace", env={"FOO": "bar"}, timeout=60)
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, "ran:/bin/sh -c echo hi")
        last = self.harness.exec_calls[-1]
        self.assertEqual(list(last.command), ["/bin/sh", "-c", "echo hi"])
        self.assertEqual(last.working_dir, "/workspace")
        self.assertEqual(dict(last.env), {"FOO": "bar"})
        self.assertEqual(last.timeout.seconds, 60)
        self.assertEqual(last.user, "")
        self.assertEqual(self.harness.exec_timeout_headers[-1], "65000")

        # Opt-in user="root" forwards across unary and streaming exec
        root_res = sb.commands.run("mkdir -p /logs/agent", user="root")
        self.assertEqual(root_res.exit_code, 0)
        self.assertEqual(self.harness.exec_calls[-1].user, "root")

        root_stream_chunks: list[str] = []
        sb.commands.run(
            "mkdir -p /logs/verifier",
            user="root",
            on_stdout=root_stream_chunks.append,
        )
        self.assertEqual(self.harness.stream_exec_calls[-1].user, "root")

        with self.assertRaises(ValueError):
            sb.commands.run("sleep 1", background=True, user="root")

        argv_res = sb.commands.run(["git", "commit", "--allow-empty-message", "-m", ""])
        self.assertEqual(argv_res.exit_code, 0)
        self.assertEqual(
            list(self.harness.exec_calls[-1].command),
            ["git", "commit", "--allow-empty-message", "-m", ""],
        )

        # Non-zero exit: unchecked vs checked
        unchecked = sb.commands.run("fail")
        self.assertEqual(unchecked.exit_code, 42)
        self.assertEqual(unchecked.stderr, "boom\n")
        with self.assertRaises(CommandExitError) as exc:
            sb.commands.run("fail", check=True)
        self.assertIsInstance(exc.exception, CodewireError)
        self.assertEqual(exc.exception.exit_code, 42)
        self.assertEqual(exc.exception.stdout, "partial\n")
        self.assertEqual(exc.exception.stderr, "boom\n")

        # Streaming callbacks via StreamExec
        out_chunks: list[str] = []
        err_chunks: list[str] = []
        stream_res = sb.commands.run(
            "echo stream",
            cwd="/workspace",
            on_stdout=out_chunks.append,
            on_stderr=err_chunks.append,
        )
        self.assertEqual(stream_res.exit_code, 0)
        self.assertEqual(stream_res.stdout, "line1\nline2\n")
        self.assertEqual(stream_res.stderr, "warn1\n")
        self.assertEqual(out_chunks, ["line1\n", "line2\n"])
        self.assertEqual(err_chunks, ["warn1\n"])
        self.assertEqual(len(self.harness.stream_exec_calls), 2)

        # Stdin via ExecService.Run
        stdin_out: list[str] = []
        stdin_res = sb.commands.run(["cat"], stdin="hello stdin", on_stdout=stdin_out.append)
        self.assertEqual(stdin_res.exit_code, 0)
        self.assertEqual(stdin_res.stdout, "echo(cat):hello stdin")
        self.assertEqual(stdin_out, ["echo(cat):hello stdin"])
        self.assertTrue(self.harness.run_closed_stdin)

        # Background handle: launch, send_stdin, wait, timeout, kill
        bg_out: list[str] = []
        bg_err: list[str] = []
        handle = sb.commands.run(
            ["worker", "finish-soon"],
            background=True,
            stdin="seed\n",
            on_stdout=bg_out.append,
            on_stderr=bg_err.append,
        )
        self.assertEqual(handle.session_id, "sess_1")
        handle.send_stdin("more\n")
        waited = handle.wait(timeout=5, poll_interval=0.01)
        self.assertEqual(waited.exit_code, 0)
        self.assertEqual(waited.stdout, "started\nin:seed\nin:more\n")
        self.assertEqual(waited.stderr, "done-err\n")
        self.assertEqual("".join(bg_out), "started\nin:seed\nin:more\n")
        self.assertEqual(bg_err, ["done-err\n"])

        long_handle = sb.commands.run(["sleep", "60"], background=True)
        with self.assertRaises(CodewireTimeoutError):
            long_handle.wait(timeout=0.03, poll_interval=0.01)
        long_handle.kill()
        self.assertEqual(long_handle.status().state, "stopped")
        self.assertEqual(len(sb.commands.list()), 2)

    def test_terminal_files_and_ports(self) -> None:
        sb = Sandbox.get("sb_1", client=self.cw)

        # Terminal
        term = sb.terminal.open(120, 40)
        self.assertEqual(term.cols, 120)
        self.assertEqual(term.rows, 40)
        rec = self.harness.sessions[term.session_id]
        self.assertTrue(rec["pty"])
        self.assertEqual((rec["cols"], rec["rows"]), (120, 40))
        term.send_stdin("ls\n")
        page = term.read_output()
        self.assertTrue(any(c.stream == "pty" and "in:ls\n" in c.text for c in page.chunks))
        term.close()
        self.assertEqual(term.status().state, "stopped")

        # Files
        self.assertEqual(sb.files.read("/workspace/hello.txt"), "hello world")
        self.assertEqual(sb.files.read_bytes("/workspace/hello.txt"), b"hello world")
        sb.files.write("/workspace/new.txt", "created")
        self.assertEqual(sb.files.read("/workspace/new.txt"), "created")
        written = sb.files.write_many(
            {"/workspace/a.txt": "alpha", "/workspace/b.bin": b"\x01\x02\x03"}
        )
        self.assertEqual(len(written), 2)
        self.assertTrue(sb.files.exists("/workspace/a.txt"))
        self.assertFalse(sb.files.exists("/workspace/nope.txt"))
        self.assertEqual(sb.files.stat("/workspace/a.txt")["size"], 5)
        self.assertTrue(any(e["name"] == "a.txt" for e in sb.files.list("/workspace")))

        sb.files.make_dir("/workspace/sub/dir")
        self.assertEqual(self.harness.mkdir_calls[-1], ("/workspace/sub/dir", True, 0))
        sb.files.rename("/workspace/a.txt", "/workspace/a2.txt")
        self.assertEqual(list(self.harness.exec_calls[-1].command), ["mv", "--", "/workspace/a.txt", "/workspace/a2.txt"])
        sb.files.remove("/workspace/sub")
        self.assertEqual(self.harness.remove_calls[-1], ("/workspace/sub", True, True))
        sb.files.remove("/workspace/a2.txt", recursive=False)
        self.assertEqual(self.harness.remove_calls[-1], ("/workspace/a2.txt", False, True))
        with self.assertRaises(PermissionDeniedError):
            sb.files.remove("/workspace/fail-rm")

        # Ports: reuse, matching access, and mismatched access refusal
        url1 = sb.ports.url(8080)
        self.assertEqual(url1, "https://8080-sb1.preview.example.test")
        self.assertEqual(self.harness.create_port_calls, 1)
        url2 = sb.ports.url(8080)
        self.assertEqual(url2, url1)
        self.assertEqual(self.harness.create_port_calls, 1)
        url3 = sb.ports.url(8080, access="creator")
        self.assertEqual(url3, url1)
        self.assertEqual(self.harness.create_port_calls, 1)
        with self.assertRaises(CodewireError) as mismatch:
            sb.ports.url(8080, access="public")
        self.assertEqual(mismatch.exception.status, 409)
        self.assertEqual(len(sb.ports.list()), 1)
        sb.ports.delete("port_8080")
        self.assertEqual(len(sb.ports.list()), 0)

    def test_typed_errors_and_validation(self) -> None:
        with self.assertRaises(NotFoundError) as nf:
            Sandbox.get("missing", client=self.cw)
        self.assertIsInstance(nf.exception, CodewireError)
        self.assertEqual(nf.exception.status, 404)

        with self.assertRaises(PermissionDeniedError) as pd:
            Sandbox.get("forbidden", client=self.cw)
        self.assertIsInstance(pd.exception, CodewireError)
        self.assertEqual(pd.exception.status, 403)

        with self.assertRaises(CodewireTimeoutError) as to:
            Sandbox.get("timeout", client=self.cw)
        self.assertIsInstance(to.exception, CodewireError)
        self.assertEqual(to.exception.status, 504)

        stuck = Sandbox.get("never-ready", client=self.cw)
        with self.assertRaises(CodewireTimeoutError):
            stuck.wait_ready(timeout=0.025, interval=0.01)

        with self.assertRaises(ValueError):
            Sandbox.create(client=self.cw, preset="a", preset_id="b")
        with self.assertRaises(ValueError):
            Sandbox.create(client=self.cw, image="alpine", resources={"cpu": 2, "cpu_millicores": 2000})
        with self.assertRaises(ValueError):
            stuck.commands.run("")
        with self.assertRaises(ValueError):
            stuck.commands.run(["", "arg"])
        with self.assertRaises(ValueError):
            stuck.ports.url(0)
        with self.assertRaises(ValueError):
            stuck.set_timeout(-10)

    def test_create_skips_wait_when_already_running(self) -> None:
        sb = Sandbox.create(client=self.cw, name="already-running", image="workspace")
        self.assertEqual(sb.state, "running")
        self.assertEqual(self.harness.get_polls, 0)

    def test_sandbox_create_secrets_selection(self) -> None:
        Sandbox.create(
            client=self.cw,
            image="workspace",
            secrets="anchor",
            network_policy="anchor-only",
            wait=False,
        )
        req = self.harness.create_request
        self.assertEqual(req.project_spec.secrets.project, "anchor")
        self.assertEqual(req.project_spec.secrets.environment, "")
        self.assertFalse(req.project_spec.secrets.organization)
        self.assertEqual(req.network_policy, "anchor-only")

        Sandbox.create(
            client=self.cw,
            image="workspace",
            secrets="platform:anchor/prod",
            wait=False,
        )
        req = self.harness.create_request
        self.assertEqual(req.project_spec.secrets.project, "platform:anchor")
        self.assertEqual(req.project_spec.secrets.environment, "prod")

        Sandbox.create(
            client=self.cw,
            image="workspace",
            secrets={
                "project": "anchor",
                "environment": "staging",
                "organization": True,
                "user": "platform",
            },
            confirm_personal_secrets=True,
            wait=False,
        )
        req = self.harness.create_request
        self.assertEqual(req.project_spec.secrets.project, "anchor")
        self.assertEqual(req.project_spec.secrets.environment, "staging")
        self.assertTrue(req.project_spec.secrets.organization)
        self.assertTrue(req.confirm_personal_secrets)

        for invalid in (
            "",
            "   ",
            "local:anchor",
            "anchor/",
            "/prod",
            "anchor/prod/extra",
            {"environment": "prod"},
            {"user": "local"},
        ):
            with self.assertRaises(ValueError, msg=f"expected failure for {invalid!r}"):
                Sandbox.create(client=self.cw, secrets=invalid, wait=False)

    def test_create_and_exec_fast_path_fallback_and_confidential_refusal(self) -> None:
        self.harness.create_and_exec_mode = "ok"
        cae = Sandbox.create_and_exec(
            "echo hi",
            client=self.cw,
            image="python:3.12-slim",
            name="one-shot",
            cwd="/workspace/app",
            command_env={"GREETING": "hi"},
            command_timeout=25,
            user="root",
            labels={"mode": "cae"},
        )
        self.assertEqual(self.harness.create_and_exec_calls, 1)
        self.assertEqual(cae.sandbox.id, "sb_cae_1")
        self.assertEqual(cae.sandbox.state, "running")
        self.assertEqual(cae.result.exit_code, 0)
        self.assertEqual(cae.result.stdout, "cae-stdout")
        req = self.harness.create_and_exec_request
        self.assertIsNotNone(req)
        assert req is not None
        self.assertEqual(list(req.initial_command.command), ["/bin/sh", "-c", "echo hi"])
        self.assertEqual(req.initial_command.working_dir, "/workspace/app")
        self.assertEqual(dict(req.initial_command.env), {"GREETING": "hi"})
        self.assertEqual(req.initial_command.timeout.seconds, 25)
        self.assertEqual(req.initial_command.user, "root")
        self.assertEqual(self.harness.create_and_exec_timeout_header, "330000")

        # Custom wait_timeout + command_timeout -> 60s + 25s + 5s = 90s.
        self.cw.sandboxes.create_and_exec(
            "echo custom-wait",
            image="alpine",
            wait_timeout=60,
            command_timeout=25,
        )
        self.assertEqual(self.harness.create_and_exec_timeout_header, "90000")

        # Omitted command_timeout -> default wait_timeout (300s) + default exec (600s) + 5s = 905s.
        self.cw.sandboxes.create_and_exec("echo default-timeouts", image="alpine")
        self.assertEqual(self.harness.create_and_exec_timeout_header, "905000")

        # Non-zero exit with check=True raises CommandExitError.
        self.harness.create_and_exec_mode = "nonzero"
        with self.assertRaises(CommandExitError) as raised:
            self.cw.sandboxes.create_and_exec(["false"], image="alpine", check=True)
        self.assertEqual(raised.exception.exit_code, 7)
        self.assertEqual(raised.exception.stderr, "cae-stderr")

        # UNIMPLEMENTED cleanly falls back to create(wait=True) + exec.
        self.harness.create_and_exec_mode = "unimplemented"
        self.harness.create_request = None
        exec_count_before = len(self.harness.exec_calls)
        fallback = self.cw.sandboxes.create_and_exec(
            ["uname", "-a"],
            name="fallback-sb",
            image="alpine",
            cwd="/tmp",
            command_env={"FALLBACK": "1"},
            command_timeout=12,
            user="root",
        )
        self.assertEqual(fallback.sandbox.id, "sb_1")
        self.assertEqual(fallback.sandbox.state, "running")
        self.assertIsNotNone(self.harness.create_request)
        assert self.harness.create_request is not None
        self.assertEqual(self.harness.create_request.name, "fallback-sb")
        self.assertEqual(len(self.harness.exec_calls), exec_count_before + 1)
        last_exec = self.harness.exec_calls[-1]
        self.assertEqual(list(last_exec.command), ["uname", "-a"])
        self.assertEqual(last_exec.working_dir, "/tmp")
        self.assertEqual(last_exec.user, "root")
        self.assertEqual(self.harness.exec_timeout_headers[-1], "17000")

        # Fallback with omitted command_timeout still uses 600s + 5s transport budget.
        self.cw.sandboxes.create_and_exec(["uname"], image="alpine")
        self.assertEqual(self.harness.exec_timeout_headers[-1], "605000")

        # Direct Environments.exec with timeout=0 also falls back to the 600s + 5s
        # transport budget (matching Go/TS SDKs) instead of clamping to 5s.
        self.cw.environments.exec("sb_1", command=["uname"], timeout=0)
        self.assertEqual(self.harness.exec_timeout_headers[-1], "605000")

        # Confidential refusal fails closed without falling back.
        self.harness.create_and_exec_mode = "ok"
        self.harness.create_request = None
        exec_count_conf = len(self.harness.exec_calls)
        with self.assertRaises(CodewireError) as conf_err:
            self.cw.sandboxes.create_and_exec(
                "echo no", isolation_tier="confidential"
            )
        self.assertEqual(conf_err.exception.status, 400)
        self.assertIn("confidential", conf_err.exception.detail)
        self.assertIsNone(self.harness.create_request)
        self.assertEqual(len(self.harness.exec_calls), exec_count_conf)

        # Low-level Environments.create_and_exec happy path + validation.
        env_obj, exec_res = self.cw.environments.create_and_exec(
            project_spec={"schema_version": 1, "working_directory": "/workspace"},
            command=["id"],
            user="root",
            timeout=10,
        )
        self.assertEqual(env_obj.id, "sb_cae_1")
        self.assertEqual(exec_res["exit_code"], 0)
        self.assertEqual(exec_res["stdout"], "cae-stdout")

        with self.assertRaises(ValueError):
            self.cw.sandboxes.create_and_exec("")
        with self.assertRaises(ValueError):
            self.cw.sandboxes.create_and_exec("echo ok", command_timeout=0)
        with self.assertRaises(ValueError):
            self.cw.sandboxes.create_and_exec("echo ok", wait_timeout=0)


if __name__ == "__main__":
    unittest.main()
