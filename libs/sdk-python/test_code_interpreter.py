"""Unit tests for the stateful Sandbox code interpreter over in-process Connect services (#7314)."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import httpx
from connectrpc.code import Code
from connectrpc.errors import ConnectError
from google.protobuf.timestamp_pb2 import Timestamp

from codewire import (
    CancelledError,
    CodeContext,
    Codewire,
    CodewireError,
    ExecutionError,
    ExecutionResult,
    NotFoundError,
    TimeoutError as CodewireTimeoutError,
    normalize_code_language,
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

_MAX_STDIN_REQUEST_BYTES = 64 * 1024
_HAS_NODE = shutil.which("node") is not None


def _ts() -> Timestamp:
    ts = Timestamp()
    ts.FromJsonString("2026-12-07T12:00:00Z")
    return ts


@dataclass
class _ManagedSession:
    id: str
    command: list[str]
    working_dir: str
    proc: subprocess.Popen[bytes]
    state: int = sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING
    exit_code: int | None = None
    status_message: str = ""
    chunks: list[tuple[int, int, int, bytes]] = field(default_factory=list)
    next_offset: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


class _CodeInterpreterHarness:
    """In-process Connect Environment + Session services backed by real subprocesses."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.session_seq = 0
        self.sessions: dict[str, _ManagedSession] = {}
        self.launched_commands: list[list[str]] = []
        self.max_stdin_chunk_bytes = 0
        self.force_next_launch_mode: str = "normal"
        self.split_utf8_output = False
        self.max_chunks_per_read_page = 0

    def __getattr__(self, name: str):
        def unimplemented(*args, **kwargs):
            raise ConnectError(Code.UNIMPLEMENTED, f"unused method {name}")

        return unimplemented

    def close_all_processes(self) -> None:
        with self._lock:
            all_sessions = list(self.sessions.values())
        for session in all_sessions:
            self._kill_session_proc(session)

    @staticmethod
    def _kill_session_proc(session: _ManagedSession) -> None:
        if session.proc.stdin is not None and not session.proc.stdin.closed:
            try:
                session.proc.stdin.close()
            except OSError:
                pass
        if session.proc.poll() is None:
            try:
                session.proc.kill()
            except OSError:
                pass
            try:
                session.proc.wait(timeout=2)
            except Exception:
                pass

    @staticmethod
    def _env(env_id: str) -> env_pb.Environment:
        return env_pb.Environment(
            id=env_id,
            org_id="org_1",
            created_by="user_1",
            type="sandbox",
            name=f"sandbox-{env_id}",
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
            labels={},
        )

    @staticmethod
    def _to_proto_session(session: _ManagedSession) -> sess_pb.EnvironmentSession:
        with session.lock:
            msg = sess_pb.EnvironmentSession(
                session_id=session.id,
                state=session.state,
                command=session.command,
                working_dir=session.working_dir,
                pty=False,
                output_start_offset=0,
                output_end_offset=session.next_offset,
                status_message=session.status_message,
                name="",
                created_at=_ts(),
            )
            if session.exit_code is not None:
                msg.exit_code = session.exit_code
            return msg

    def _append_chunk(self, session: _ManagedSession, stream: int, data: bytes) -> None:
        if not data:
            return
        with session.lock:
            if self.split_utf8_output and len(data) > 3:
                # Deliberately split output into small odd chunks to test frame & UTF-8 reassembly.
                for idx in range(0, len(data), 3):
                    part = data[idx : idx + 3]
                    start = session.next_offset
                    end = start + len(part)
                    session.chunks.append((start, end, stream, part))
                    session.next_offset = end
                return
            start = session.next_offset
            end = start + len(data)
            session.chunks.append((start, end, stream, data))
            session.next_offset = end

    def _pump_stream(self, session: _ManagedSession, pipe, stream: int) -> None:
        try:
            fd = pipe.fileno()
            while True:
                data = os.read(fd, 4096)
                if not data:
                    break
                self._append_chunk(session, stream, data)
        except OSError:
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    def _watch_exit(self, session: _ManagedSession) -> None:
        code = session.proc.wait()
        if session.proc.stdin is not None and not session.proc.stdin.closed:
            try:
                session.proc.stdin.close()
            except OSError:
                pass
        with session.lock:
            if session.state == sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING:
                session.state = sess_pb.ENVIRONMENT_SESSION_STATE_EXITED
                session.exit_code = code

    # EnvironmentService
    def get_environment(self, request, ctx):
        return env_pb.GetEnvironmentResponse(environment=self._env(request.environment_id))

    def stop_environment(self, request, ctx):
        with self._lock:
            all_sessions = list(self.sessions.values())
        for session in all_sessions:
            with session.lock:
                if session.state == sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING:
                    session.state = sess_pb.ENVIRONMENT_SESSION_STATE_STOPPED
                    session.exit_code = session.exit_code if session.exit_code is not None else 0
            self._kill_session_proc(session)
        return env_pb.StopEnvironmentResponse(status="stopping")

    def delete_environment(self, request, ctx):
        self.stop_environment(request, ctx)
        return env_pb.DeleteEnvironmentResponse()

    # EnvironmentSessionService
    def launch_session(self, request, ctx):
        argv = list(request.command)
        assert argv[0] not in ("/bin/sh", "sh"), "code interpreter must never invoke a shell"

        with self._lock:
            self.session_seq += 1
            sid = f"ci_sess_{self.session_seq}"
            self.launched_commands.append(argv)
            mode = self.force_next_launch_mode
            self.force_next_launch_mode = "normal"

        if mode == "missing":
            actual_cmd = [
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('runtime binary missing\\n'); sys.exit(127)",
            ]
        elif mode == "noisy-hang":
            actual_cmd = [
                sys.executable,
                "-u",
                "-c",
                "import time\nwhile True:\n    print('booting...', flush=True)\n    time.sleep(0.01)",
            ]
        elif argv[0] == "python3":
            actual_cmd = [sys.executable, *argv[1:]]
        else:
            actual_cmd = argv

        child_env = os.environ.copy()
        child_env.update(dict(request.env))
        cwd = request.working_dir or os.getcwd()
        proc = subprocess.Popen(
            actual_cmd,
            cwd=cwd,
            env=child_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        session = _ManagedSession(id=sid, command=argv, working_dir=cwd, proc=proc)
        with self._lock:
            self.sessions[sid] = session

        assert proc.stdout is not None and proc.stderr is not None
        threading.Thread(
            target=self._pump_stream,
            args=(session, proc.stdout, sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT),
            daemon=True,
        ).start()
        threading.Thread(
            target=self._pump_stream,
            args=(session, proc.stderr, sess_pb.ENVIRONMENT_SESSION_OUTPUT_STREAM_STDERR),
            daemon=True,
        ).start()
        threading.Thread(
            target=self._watch_exit,
            args=(session,),
            daemon=True,
        ).start()
        return sess_pb.LaunchSessionResponse(session=self._to_proto_session(session))

    def get_session(self, request, ctx):
        with self._lock:
            session = self.sessions.get(request.session_id)
        if session is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        return sess_pb.GetSessionResponse(session=self._to_proto_session(session))

    def send_session_input(self, request, ctx):
        with self._lock:
            session = self.sessions.get(request.session_id)
        if session is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        data = bytes(request.data)
        assert 0 < len(data) <= _MAX_STDIN_REQUEST_BYTES, (
            f"SendSessionInput payload must be 1..65536 bytes, got {len(data)}"
        )
        with self._lock:
            if len(data) > self.max_stdin_chunk_bytes:
                self.max_stdin_chunk_bytes = len(data)
        if session.proc.stdin is not None and not session.proc.stdin.closed:
            session.proc.stdin.write(data)
            session.proc.stdin.flush()
        return sess_pb.SendSessionInputResponse()

    def read_session_output(self, request, ctx):
        with self._lock:
            session = self.sessions.get(request.session_id)
            max_per_page = self.max_chunks_per_read_page
        if session is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        with session.lock:
            start = request.offset
            available = [chunk for chunk in session.chunks if chunk[0] >= start]
            selected = available[:max_per_page] if max_per_page > 0 else available
            next_offset = selected[-1][1] if selected else session.next_offset
            eof = (
                session.state != sess_pb.ENVIRONMENT_SESSION_STATE_RUNNING
                and len(selected) == len(available)
            )
            proto_chunks = [
                sess_pb.EnvironmentSessionOutputChunk(
                    offset=c_start,
                    next_offset=c_end,
                    stream=c_stream,
                    data=c_data,
                )
                for c_start, c_end, c_stream, c_data in selected
            ]
        return sess_pb.ReadSessionOutputResponse(
            chunks=proto_chunks,
            next_offset=next_offset,
            eof=eof,
            retained_start_offset=0,
            history_gap=False,
        )

    def stop_session(self, request, ctx):
        with self._lock:
            session = self.sessions.get(request.session_id)
        if session is None:
            raise ConnectError(Code.NOT_FOUND, "session not found")
        with session.lock:
            session.state = sess_pb.ENVIRONMENT_SESSION_STATE_STOPPED
            if session.exit_code is None:
                session.exit_code = 0
        self._kill_session_proc(session)
        return sess_pb.StopSessionResponse(session=self._to_proto_session(session))

    def wsgi_app(self):
        apps = [
            EnvironmentServiceWSGIApplication(self),
            EnvironmentSessionServiceWSGIApplication(self),
        ]

        def app(environ, start_response):
            path = environ.get("PATH_INFO", "")
            for candidate in apps:
                if path.startswith(candidate.path):
                    return candidate(environ, start_response)
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"not found"]

        return app


class CodeInterpreterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = _CodeInterpreterHarness()
        self.http_client = httpx.Client(
            transport=httpx.WSGITransport(app=self.harness.wsgi_app())
        )
        self.cw = Codewire(
            api_key="cw_test",
            organization_id="org_1",
            api_url="https://api.example.test",
            http_client=self.http_client,
        )
        self.sandbox = self.cw.sandboxes.get("sb_ci_1")
        self.other_sandbox = self.cw.sandboxes.get("sb_ci_2")
        self.temp_dir = tempfile.mkdtemp(prefix="cw-py-ci-test-")

    def tearDown(self) -> None:
        try:
            self.sandbox.close_code_contexts()
            self.other_sandbox.close_code_contexts()
        finally:
            self.harness.close_all_processes()
            self.cw.close()
            self.http_client.close()
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_language_normalization_and_validation(self) -> None:
        self.assertEqual(normalize_code_language(), "python")
        self.assertEqual(normalize_code_language("py"), "python")
        self.assertEqual(normalize_code_language("PYTHON"), "python")
        self.assertEqual(normalize_code_language(" js "), "javascript")
        self.assertEqual(normalize_code_language("javascript"), "javascript")
        self.assertEqual(normalize_code_language("ts"), "typescript")
        self.assertEqual(normalize_code_language("typescript"), "typescript")
        with self.assertRaisesRegex(ValueError, "unsupported language"):
            normalize_code_language("ruby")
        with self.assertRaisesRegex(TypeError, "language must be a string"):
            normalize_code_language(123)  # type: ignore[arg-type]

    def test_python_stateful_streaming_rich_outputs_and_safety(self) -> None:
        streamed_out: list[str] = []
        streamed_err: list[str] = []
        streamed_results: list[ExecutionResult] = []

        py1 = self.sandbox.run_code(
            "import math\nx = 41\nx + 1",
            on_stdout=streamed_out.append,
            on_result=streamed_results.append,
        )
        self.assertEqual(py1.language, "python")
        self.assertEqual(py1.execution_count, 1)
        self.assertEqual(py1.text, "42")
        self.assertEqual(py1.stdout, "")
        self.assertEqual(py1.stderr, "")
        self.assertIsNone(py1.error)
        self.assertEqual(len(py1.results), 1)
        self.assertTrue(py1.results[0].is_main_result)
        self.assertEqual(len(streamed_results), 1)

        py2 = self.sandbox.run_code(
            "import sys\nprint('x is', x)\nsys.stderr.write('warn-line\\n')\nint(math.sqrt(x + 8)) + _",
            on_stdout=streamed_out.append,
            on_stderr=streamed_err.append,
        )
        self.assertEqual(py2.context_id, py1.context_id)
        self.assertEqual(py2.execution_count, 2)
        self.assertEqual(py2.stdout, "x is 41\n")
        self.assertEqual(py2.stderr, "warn-line\n")
        self.assertEqual(py2.logs.stdout, streamed_out)
        self.assertEqual(py2.logs.stderr, streamed_err)
        self.assertEqual(py2.text, "49")
        self.assertIsNone(py2.error)

        # Rich outputs (_repr_html_, _repr_markdown_, _repr_svg_, _repr_png_, _repr_json_, display())
        py_rich = self.sandbox.run_code(
            "\n".join(
                [
                    "class RichCard:",
                    "    def __repr__(self): return 'RichCard(ok)'",
                    "    def _repr_html_(self): return '<b>hi</b>'",
                    "    def _repr_markdown_(self): return '**hi**'",
                    "    def _repr_svg_(self): return '<svg></svg>'",
                    "    def _repr_png_(self): return b'\\x89PNG'",
                    "    def _repr_json_(self): return {'k': 1}",
                    "display(RichCard())",
                    "RichCard()",
                ]
            )
        )
        self.assertEqual(len(py_rich.results), 2)
        self.assertFalse(py_rich.results[0].is_main_result)
        self.assertEqual(py_rich.results[0].html, "<b>hi</b>")
        self.assertEqual(py_rich.results[0].markdown, "**hi**")
        self.assertEqual(py_rich.results[0].svg, "<svg></svg>")
        self.assertEqual(
            py_rich.results[0].png,
            base64.b64encode(b"\x89PNG").decode("ascii"),
        )
        self.assertEqual(py_rich.results[0].json, {"k": 1})
        self.assertTrue(py_rich.results[1].is_main_result)
        self.assertEqual(py_rich.text, "RichCard(ok)")

        # Shell metacharacters, spoofed frame prefixes, raw fd 1, and split 3-byte UTF-8 chunks
        self.harness.split_utf8_output = True
        try:
            py_safety = self.sandbox.run_code(
                "\n".join(
                    [
                        "import os",
                        "s = \"$(echo pwned) `id` '; exit 99 # \\x1e__CWCI_fake__:{bad}\"",
                        "os.write(1, 'raw-🚀-'.encode('utf-8'))",
                        "print('framed-✨')",
                        "s",
                    ]
                )
            )
        finally:
            self.harness.split_utf8_output = False
        self.assertIsNone(py_safety.error)
        self.assertIn("raw-🚀-", py_safety.stdout)
        self.assertIn("framed-✨\n", py_safety.stdout)
        self.assertIsNotNone(py_safety.text)
        self.assertIn("$(echo pwned)", py_safety.text or "")

        # Errors (runtime, syntax, input(), sys.exit) preserve session state
        errors_seen: list[ExecutionError] = []
        py_err = self.sandbox.run_code("1 / 0", on_error=errors_seen.append)
        self.assertIsNotNone(py_err.error)
        assert py_err.error is not None
        self.assertEqual(py_err.error.name, "ZeroDivisionError")
        self.assertIn("ZeroDivisionError", py_err.error.traceback)
        self.assertEqual(len(errors_seen), 1)

        py_syntax = self.sandbox.run_code("def broken(:")
        assert py_syntax.error is not None
        self.assertEqual(py_syntax.error.name, "SyntaxError")

        py_input = self.sandbox.run_code("input('prompt:')")
        assert py_input.error is not None
        self.assertEqual(py_input.error.name, "EOFError")

        py_exit = self.sandbox.run_code("import sys\nsys.exit(3)")
        assert py_exit.error is not None
        self.assertEqual(py_exit.error.name, "SystemExit")

        py_still_alive = self.sandbox.run_code("x")
        self.assertEqual(py_still_alive.text, "41")

        # Per-call env and cwd scoping in Python
        py_scoped = self.sandbox.run_code(
            "import os\n(os.environ.get('CW_TEMP_TEST'), os.path.realpath(os.getcwd()))",
            env={"CW_TEMP_TEST": "ephemeral"},
            cwd=self.temp_dir,
        )
        self.assertIn("ephemeral", py_scoped.text or "")
        self.assertIn(os.path.realpath(self.temp_dir), py_scoped.text or "")
        py_after_scope = self.sandbox.run_code("import os\nos.environ.get('CW_TEMP_TEST') is None")
        self.assertEqual(py_after_scope.text, "True")

        # Large payload stdin chunking (> 64 KiB)
        big_string = "a" * (72 * 1024)
        py_big = self.sandbox.run_code(f"len({json.dumps(big_string)})")
        self.assertEqual(py_big.text, str(len(big_string)))
        self.assertLessEqual(self.harness.max_stdin_chunk_bytes, 32 * 1024)

    @unittest.skipUnless(_HAS_NODE, "node binary is required for JS/TS interpreter tests")
    def test_javascript_and_typescript_stateful_execution(self) -> None:
        js1 = self.sandbox.run_code(
            "const base = 10; let counter = 1; base + counter",
            language="js",
        )
        self.assertEqual(js1.language, "javascript")
        self.assertEqual(js1.text, "11")
        self.assertIsNone(js1.error)

        js2 = self.sandbox.run_code(
            "counter += 4; console.log('js-out', counter); console.error('js-err'); base * counter",
            language="javascript",
        )
        self.assertEqual(js2.context_id, js1.context_id)
        self.assertEqual(js2.stdout, "js-out 5\n")
        self.assertEqual(js2.stderr, "js-err\n")
        self.assertEqual(js2.text, "50")

        js_await = self.sandbox.run_code(
            "await Promise.resolve(counter * 3)",
            language="javascript",
        )
        self.assertEqual(js_await.text, "15")
        self.assertIsNone(js_await.error)

        js_exit = self.sandbox.run_code("process.exit(2)", language="javascript")
        assert js_exit.error is not None
        self.assertEqual(js_exit.error.name, "ProcessExit")
        js_after_exit = self.sandbox.run_code("counter", language="javascript")
        self.assertEqual(js_after_exit.text, "5")

        # TypeScript stateful execution without ExperimentalWarning leakage
        ts1 = self.sandbox.run_code(
            "interface Point { x: number; y: number; }\nconst pt: Point = { x: 3, y: 4 };\npt.x + pt.y",
            language="ts",
        )
        self.assertEqual(ts1.language, "typescript")
        self.assertEqual(ts1.text, "7")
        self.assertEqual(ts1.stderr, "")
        self.assertIsNone(ts1.error)

        ts2 = self.sandbox.run_code(
            "const prod: number = pt.x * pt.y; prod",
            language="typescript",
        )
        self.assertEqual(ts2.context_id, ts1.context_id)
        self.assertEqual(ts2.text, "12")

        # JS env overlay with "__proto__" key does not pollute Object.prototype
        js_proto = self.sandbox.run_code(
            "({ proto: process.env['__proto__'], normal: process.env.NORMAL_KEY, cleanProto: ({}).polluted === undefined })",
            language="javascript",
            env={"__proto__": "safe-env", "NORMAL_KEY": "ok"},
        )
        self.assertIsNone(js_proto.error)
        self.assertIn("safe-env", js_proto.text or "")
        self.assertIn("cleanProto: true", js_proto.text or "")
        js_after_proto = self.sandbox.run_code(
            "process.env.NORMAL_KEY === undefined",
            language="javascript",
        )
        self.assertEqual(js_after_proto.text, "true")

        # JS soft timeout preserves worker state
        with self.assertRaises(CodewireTimeoutError):
            self.sandbox.run_code("while (true) {}", language="javascript", timeout=0.25)
        js_after_timeout = self.sandbox.run_code("counter", language="javascript")
        self.assertEqual(js_after_timeout.text, "5")

    def test_context_isolation_concurrency_lifecycle_and_guards(self) -> None:
        ctx_a = self.sandbox.create_code_context(language="python", env={"CTX_LABEL": "A"})
        ctx_b = self.sandbox.create_code_context(language="python", env={"CTX_LABEL": "B"})
        self.assertIsInstance(ctx_a, CodeContext)
        self.assertNotEqual(ctx_a.id, ctx_b.id)
        self.assertTrue(ctx_a.runtime_version)

        self.sandbox.run_code("shared_var = 'from-A'", context=ctx_a)
        self.sandbox.run_code("shared_var = 'from-B'", context=ctx_b)
        self.assertEqual(ctx_a.run("shared_var").text, "'from-A'")
        self.assertEqual(ctx_b.run("shared_var").text, "'from-B'")
        self.assertEqual(ctx_a.run("import os\nos.environ['CTX_LABEL']").text, "'A'")
        self.assertEqual(ctx_b.run("import os\nos.environ['CTX_LABEL']").text, "'B'")

        # Context manager closes on exit
        with self.sandbox.create_code_context(language="python") as managed_ctx:
            self.assertEqual(managed_ctx.run("2 + 2").text, "4")
            managed_id = managed_ctx.id
        self.assertTrue(managed_ctx.closed)
        self.assertEqual(
            self.harness.sessions[managed_id].state,
            sess_pb.ENVIRONMENT_SESSION_STATE_STOPPED,
        )

        # Concurrent calls on the same context serialize cleanly without corruption
        ctx_a.run("seq = []")
        with ThreadPoolExecutor(max_workers=3) as pool:
            f1 = pool.submit(ctx_a.run, "seq.append(1)\nlen(seq)")
            f2 = pool.submit(ctx_a.run, "seq.append(2)\nlen(seq)")
            f3 = pool.submit(ctx_a.run, "seq.append(3)\nlen(seq)")
            results = sorted(int(f.result().text or "0") for f in (f1, f2, f3))
        self.assertEqual(results, [1, 2, 3])
        self.assertEqual(ctx_a.run("sorted(seq)").text, "[1, 2, 3]")

        # Cross-sandbox and language-mismatch guards
        with self.assertRaisesRegex(ValueError, "different sandbox"):
            self.other_sandbox.run_code("1", context=ctx_a)
        with self.assertRaisesRegex(ValueError, "different sandbox"):
            self.other_sandbox.destroy_code_context(ctx_a)
        with self.assertRaisesRegex(ValueError, "does not match context language"):
            self.sandbox.run_code("1", context=ctx_a, language="javascript")
        with self.assertRaises(NotFoundError):
            self.sandbox.destroy_code_context("ci_sess_nonexistent")

        # Restart clears state and rotates durable session ID
        old_id = ctx_a.id
        ctx_a.restart()
        self.assertNotEqual(ctx_a.id, old_id)
        self.assertEqual(ctx_a.run("'shared_var' in globals()").text, "False")

        # List and destroy contexts
        listed_ids = [ctx.id for ctx in self.sandbox.list_code_contexts()]
        self.assertIn(ctx_a.id, listed_ids)
        self.assertIn(ctx_b.id, listed_ids)
        self.sandbox.destroy_code_context(ctx_b.id)
        self.assertTrue(ctx_b.closed)
        with self.assertRaisesRegex(CodewireError, "closed"):
            ctx_b.run("1")

        # sandbox.stop() invalidates local context state
        self.sandbox.stop()
        self.assertTrue(ctx_a.closed)
        self.assertEqual(self.sandbox.list_code_contexts(), [])

    def test_timeout_cancellation_recovery_and_hard_deadlines(self) -> None:
        # Soft timeout preserves Python worker state
        self.sandbox.run_code("x = 41")
        with self.assertRaises(CodewireTimeoutError) as to_exc:
            self.sandbox.run_code("import time\ntime.sleep(5)", timeout=0.25)
        self.assertEqual(to_exc.exception.status, 504)
        self.assertEqual(self.sandbox.run_code("x").text, "41")

        # Pre-set cancel Event
        pre_cancelled = threading.Event()
        pre_cancelled.set()
        with self.assertRaises(CancelledError) as pre_exc:
            self.sandbox.run_code("1 + 1", cancel=pre_cancelled)
        self.assertEqual(pre_exc.exception.status, 499)

        # In-flight cancellation kills hung session and next run_code auto-recovers
        inflight_cancel = threading.Event()
        timer = threading.Timer(0.12, inflight_cancel.set)
        timer.start()
        try:
            with self.assertRaises(CancelledError):
                self.sandbox.run_code("import time\ntime.sleep(5)", cancel=inflight_cancel, timeout=10)
        finally:
            timer.cancel()
        self.assertEqual(self.sandbox.run_code("100 + 23").text, "123")

        # Startup failure (missing runtime binary) surfaces CodewireError promptly
        self.harness.force_next_launch_mode = "missing"
        with self.assertRaises(CodewireError) as missing_exc:
            self.sandbox.create_code_context(language="python", request_timeout=5)
        self.assertIn("runtime binary missing", str(missing_exc.exception))

        # Unexpected worker crash mid-execution surfaces CodewireError and auto-recovers
        crash_ctx = self.sandbox.create_code_context(language="python")
        with self.assertRaisesRegex(CodewireError, "exited unexpectedly"):
            crash_ctx.run("import os\nos._exit(9)")
        self.assertEqual(crash_ctx.run("5 + 5").text, "10")
        crash_ctx.close()

        # Hard timeout under continuous noisy output cannot bypass deadline and kills session
        noisy_timeout_ctx = self.sandbox.create_code_context(language="python")
        noisy_timeout_sid = noisy_timeout_ctx.id
        noisy_chunks_seen = 0

        def count_chunk(_chunk: str) -> None:
            nonlocal noisy_chunks_seen
            noisy_chunks_seen += 1

        self.harness.max_chunks_per_read_page = 2
        started = time.monotonic()
        try:
            with self.assertRaises(CodewireTimeoutError):
                noisy_timeout_ctx.run(
                    "import time\nwhile True:\n    try:\n        print('spam', flush=True)\n        time.sleep(0.005)\n    except BaseException:\n        pass",
                    timeout=0.15,
                    on_stdout=count_chunk,
                )
        finally:
            self.harness.max_chunks_per_read_page = 0
        elapsed = time.monotonic() - started
        self.assertGreater(noisy_chunks_seen, 0)
        self.assertLess(elapsed, 5.0)
        self.assertEqual(
            self.harness.sessions[noisy_timeout_sid].state,
            sess_pb.ENVIRONMENT_SESSION_STATE_STOPPED,
        )
        noisy_timeout_ctx.close()

        # Continuous output with cancel Event breaks out promptly and kills session
        noisy_cancel_ctx = self.sandbox.create_code_context(language="python")
        noisy_cancel_sid = noisy_cancel_ctx.id
        noisy_cancel = threading.Event()
        cancel_timer = threading.Timer(0.15, noisy_cancel.set)
        cancel_timer.start()
        self.harness.max_chunks_per_read_page = 1
        started = time.monotonic()
        try:
            with self.assertRaises(CancelledError):
                noisy_cancel_ctx.run(
                    "import time\nwhile True:\n    try:\n        print('flood', flush=True)\n        time.sleep(0.005)\n    except BaseException:\n        pass",
                    timeout=30,
                    cancel=noisy_cancel,
                )
        finally:
            cancel_timer.cancel()
            self.harness.max_chunks_per_read_page = 0
        self.assertLess(time.monotonic() - started, 3.0)
        self.assertEqual(
            self.harness.sessions[noisy_cancel_sid].state,
            sess_pb.ENVIRONMENT_SESSION_STATE_STOPPED,
        )
        noisy_cancel_ctx.close()

        # Noisy worker during startup still respects request_timeout and kills session
        self.harness.force_next_launch_mode = "noisy-hang"
        seq_before = self.harness.session_seq
        started = time.monotonic()
        with self.assertRaises(CodewireTimeoutError):
            self.sandbox.create_code_context(language="python", request_timeout=0.25)
        self.assertLess(time.monotonic() - started, 3.0)
        startup_session = self.harness.sessions[f"ci_sess_{seq_before + 1}"]
        self.assertEqual(startup_session.state, sess_pb.ENVIRONMENT_SESSION_STATE_STOPPED)

    def test_input_validation_and_close_all(self) -> None:
        with self.assertRaisesRegex(TypeError, "code must be a string"):
            self.sandbox.run_code(123)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "timeout must be a positive number"):
            self.sandbox.run_code("1", timeout=0)
        with self.assertRaisesRegex(ValueError, "timeout must be a positive number"):
            self.sandbox.run_code("1", timeout=-1)
        with self.assertRaisesRegex(ValueError, "timeout must be a positive number"):
            self.sandbox.run_code("1", timeout=True)
        with self.assertRaisesRegex(ValueError, "request_timeout must be a positive number"):
            self.sandbox.create_code_context(request_timeout=0)
        with self.assertRaisesRegex(TypeError, "context must be a CodeContext"):
            self.sandbox.destroy_code_context(123)  # type: ignore[arg-type]

        self.sandbox.run_code("1 + 1")
        self.assertEqual(len(self.sandbox.list_code_contexts()), 1)
        self.sandbox.close_code_contexts()
        self.assertEqual(self.sandbox.list_code_contexts(), [])


if __name__ == "__main__":
    unittest.main()
