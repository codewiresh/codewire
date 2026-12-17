#!/usr/bin/env python3
"""Unit and contract tests for scripts/runtime/dev/computesdk-rollout-soak.py (#8068)."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
import urllib.error
import sys

MODULE_PATH = (
    Path(__file__).resolve().parents[1] / "dev" / "computesdk-rollout-soak.py"
)
SPEC = importlib.util.spec_from_file_location("computesdk_rollout_soak", MODULE_PATH)
assert SPEC and SPEC.loader
soak = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = soak
SPEC.loader.exec_module(soak)

GOOD_HASH = "a" * 64
PROBE_OK_B64 = base64.b64encode(b"PROBE_OK\n").decode("ascii")
EXEC_OK_B64 = base64.b64encode(f"EXEC_OK hash={GOOD_HASH}\n".encode("utf-8")).decode("ascii")


class FakeApiState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.calls: list[tuple[str, dict, str]] = []
        self.next_id = 1
        self.live_envs: dict[str, dict[str, str]] = {
            "env-unrelated": {"id": "env-unrelated", "name": "user-sandbox-keep"},
        }
        self.deleted_ids: list[str] = []
        self.create_delay_s = 0.0
        self.create_state = "ENVIRONMENT_STATE_RUNNING"
        self.create_http_error: tuple[int, str, str] | None = None
        self.create_drop_after_record = False
        self.create_return_missing_id = False
        self.create_redirect_url = ""
        self.poll_states: list[str] = []
        self.probe_exit_code = 0
        self.probe_stdout_b64 = PROBE_OK_B64
        self.probe_delay_s = 0.0
        self.exec_exit_code = 0
        self.exec_stdout_b64 = EXEC_OK_B64
        self.exec_delay_s = 0.0
        self.delete_failures_remaining = 0
        self.max_concurrent_creates = 0
        self._in_flight_creates = 0


def start_fake_api(state: FakeApiState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def _reply(self, status: int, body: dict) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("traceparent", "00-" + ("b" * 32) + "-" + ("c" * 16) + "-01")
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8")) if raw else {}
            auth = self.headers.get("Authorization") or ""
            with state.lock:
                state.calls.append((self.path, payload, auth))

            if self.path.endswith("/ListOrganizations"):
                self._reply(200, {"organizations": [{"organization": {"id": "org-dev-smoke"}}]})
                return

            if self.path.endswith("/CreateEnvironment"):
                if state.create_redirect_url:
                    self.send_response(302)
                    self.send_header("Location", state.create_redirect_url)
                    self.end_headers()
                    return
                if state.create_http_error is not None:
                    st, code, msg = state.create_http_error
                    self._reply(st, {"code": code, "message": msg})
                    return
                with state.lock:
                    state._in_flight_creates += 1
                    state.max_concurrent_creates = max(
                        state.max_concurrent_creates, state._in_flight_creates
                    )
                    eid = f"env-{state.next_id}"
                    state.next_id += 1
                    name = str(payload.get("name") or "")
                    state.live_envs[eid] = {"id": eid, "name": name}
                try:
                    if state.create_delay_s > 0:
                        time.sleep(state.create_delay_s)
                finally:
                    with state.lock:
                        state._in_flight_creates -= 1
                if state.create_drop_after_record:
                    # Simulate mid-flight connection reset after server created the sandbox.
                    self.connection.close()
                    return
                if state.create_return_missing_id:
                    self._reply(200, {"environment": {"state": state.create_state}})
                    return
                self._reply(
                    200,
                    {
                        "environment": {
                            "id": eid,
                            "name": name,
                            "orgId": payload.get("orgId"),
                            "state": state.create_state,
                        }
                    },
                )
                return

            if self.path.endswith("/GetEnvironment"):
                with state.lock:
                    st = (
                        state.poll_states.pop(0)
                        if state.poll_states
                        else "ENVIRONMENT_STATE_RUNNING"
                    )
                self._reply(
                    200,
                    {"environment": {"id": payload.get("environmentId"), "state": st}},
                )
                return

            if self.path.endswith("/ListEnvironments"):
                with state.lock:
                    envs = list(state.live_envs.values())
                self._reply(200, {"environments": envs})
                return

            if self.path.endswith("/Exec"):
                cmd_list = payload.get("command") or []
                cmd_str = " ".join(cmd_list) if isinstance(cmd_list, list) else str(cmd_list)
                is_probe = "PROBE_OK" in cmd_str
                if is_probe:
                    if state.probe_delay_s > 0:
                        time.sleep(state.probe_delay_s)
                    self._reply(
                        200,
                        {"exitCode": state.probe_exit_code, "stdout": state.probe_stdout_b64},
                    )
                else:
                    if state.exec_delay_s > 0:
                        time.sleep(state.exec_delay_s)
                    self._reply(
                        200,
                        {"exitCode": state.exec_exit_code, "stdout": state.exec_stdout_b64},
                    )
                return

            if self.path.endswith("/DeleteEnvironment"):
                eid = str(payload.get("environmentId") or "")
                with state.lock:
                    if state.delete_failures_remaining > 0:
                        state.delete_failures_remaining -= 1
                        fail = True
                    else:
                        fail = False
                if fail:
                    self._reply(503, {"code": "unavailable", "message": "transient delete error"})
                    return
                with state.lock:
                    state.deleted_ids.append(eid)
                    state.live_envs.pop(eid, None)
                self._reply(200, {})
                return

            self._reply(404, {"code": "not_found", "message": self.path})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


class ClassifierTests(unittest.TestCase):
    def test_exact_failure_classification_matrix(self) -> None:
        self.assertEqual(soak.classify_failure("create", TimeoutError("t")), "step_timeout")
        self.assertEqual(soak.classify_failure("probe", socket.timeout("t")), "step_timeout")
        self.assertEqual(
            soak.classify_failure("exec", soak.StepTimeoutError("deadline")),
            "step_timeout",
        )
        self.assertEqual(
            soak.classify_failure(
                "create", soak.ConnectHttpError(504, "deadline_exceeded", "timeout")
            ),
            "step_timeout",
        )
        self.assertEqual(
            soak.classify_failure("create", urllib.error.URLError(socket.timeout("t"))),
            "step_timeout",
        )

        self.assertEqual(
            soak.classify_failure("create", urllib.error.URLError("dns failure")),
            "TypeError",
        )
        self.assertEqual(
            soak.classify_failure("probe", ConnectionResetError("reset")),
            "TypeError",
        )
        self.assertEqual(
            soak.classify_failure("exec", ssl.SSLError("tls")),
            "TypeError",
        )
        self.assertEqual(
            soak.classify_failure(
                "create", soak.ConnectHttpError(503, "unavailable", "envoy reset")
            ),
            "TypeError",
        )
        self.assertEqual(
            soak.classify_failure("create", soak.MalformedResponseError("missing id")),
            "TypeError",
        )

        self.assertEqual(
            soak.classify_failure("probe", soak.ProbeFailedError("exit_code=1")),
            "probe_failed",
        )
        self.assertEqual(
            soak.classify_failure(
                "exec", soak.ConnectHttpError(500, "internal", "guest error")
            ),
            "probe_failed",
        )

        # Any error on cleanup is always cleanup_failed.
        self.assertEqual(soak.classify_failure("cleanup", TimeoutError("t")), "cleanup_failed")
        self.assertEqual(
            soak.classify_failure("cleanup", ConnectionResetError("r")),
            "cleanup_failed",
        )
        self.assertEqual(
            soak.classify_failure("cleanup", soak.ConnectHttpError(500, "internal", "err")),
            "cleanup_failed",
        )


class GateEvaluationTests(unittest.TestCase):
    @staticmethod
    def _mk_result(
        *,
        ok: bool = True,
        failure_class: str = "",
        cleanup_ok: bool = True,
        create_ms: int = 1200,
    ) -> soak.IterationResult:
        return soak.IterationResult(
            phase="soak",
            sandbox_name="cw-rollout-soak-1",
            environment_id="env-1",
            ok=ok,
            failure_class=failure_class,
            failed_step="" if ok else "create",
            cleanup_ok=cleanup_ok,
            create_ms=create_ms,
            probe_ms=100,
            exec_ms=200,
            cleanup_ms=150,
            total_ms=create_ms + 450,
            trace_id="t",
            detail="",
        )

    def test_passes_when_zero_failures_and_p99_within_budget(self) -> None:
        results = [self._mk_result(create_ms=ms) for ms in (800, 1200, 1800, 2400, 3100)]
        ev = soak.evaluate_gate(results, p99_create_budget_s=10.0)
        self.assertTrue(ev.ok)
        self.assertEqual(ev.failed_runs, 0)
        self.assertEqual(ev.cleanup_failures, 0)
        self.assertEqual(ev.p99_create_ms, 3100)

    def test_fails_closed_on_zero_runs(self) -> None:
        ev = soak.evaluate_gate([], p99_create_budget_s=10.0, min_runs=1)
        self.assertFalse(ev.ok)
        self.assertIn("insufficient_runs(0<1)", ev.reasons)

    def test_fails_closed_on_any_single_failure_class(self) -> None:
        for fc in soak.FAILURE_CLASSES:
            results = [self._mk_result(), self._mk_result(ok=False, failure_class=fc)]
            ev = soak.evaluate_gate(results, p99_create_budget_s=10.0)
            self.assertFalse(ev.ok, f"expected failure for {fc}")
            self.assertEqual(ev.failure_counts[fc], 1)

    def test_fails_closed_on_p99_create_budget_exceeded(self) -> None:
        results = [self._mk_result(create_ms=1500) for _ in range(9)] + [
            self._mk_result(create_ms=11200)
        ]
        ev = soak.evaluate_gate(results, p99_create_budget_s=10.0)
        self.assertFalse(ev.ok)
        self.assertEqual(ev.p99_create_ms, 11200)
        self.assertEqual(ev.inline_fallback_count, 1)
        self.assertTrue(any("p99_create_exceeded" in r for r in ev.reasons))

    def test_fails_closed_on_pending_uncleaned_sandboxes(self) -> None:
        ev = soak.evaluate_gate([self._mk_result()], p99_create_budget_s=10.0, pending_cleanups=1)
        self.assertFalse(ev.ok)
        self.assertTrue(any("uncleaned_scratch_sandboxes" in r for r in ev.reasons))


class RunnerAndCliTests(unittest.TestCase):
    def _make_runner(self, url: str, **kwargs: object) -> soak.RolloutSoakRunner:
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("cw_" + ("1" * 64) + "\n")
            key_path = tf.name
        self.addCleanup(lambda: Path(key_path).unlink(missing_ok=True))
        client = soak.ConnectClient(url, soak.ApiKeySource(key_path))
        return soak.RolloutSoakRunner(client, poll_interval_s=0.02, log_fn=lambda _r: None, **kwargs)

    def test_exact_computesdk_sequence_and_cleanup(self) -> None:
        state = FakeApiState()
        state.create_state = "ENVIRONMENT_STATE_CREATING"
        state.poll_states = ["ENVIRONMENT_STATE_STARTING", "ENVIRONMENT_STATE_RUNNING"]
        srv, url = start_fake_api(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        runner = self._make_runner(url)
        res = runner.run_iteration("soak")
        self.assertTrue(res.ok)
        self.assertTrue(res.cleanup_ok)
        self.assertEqual(state.deleted_ids, ["env-1"])
        self.assertIn("env-unrelated", state.live_envs)
        self.assertNotIn("env-1", state.live_envs)

        methods = [path.rsplit("/", 1)[-1] for path, _, _ in state.calls]
        self.assertEqual(
            methods,
            [
                "ListOrganizations",
                "CreateEnvironment",
                "GetEnvironment",
                "GetEnvironment",
                "Exec",
                "Exec",
                "DeleteEnvironment",
            ],
        )

    def test_probe_failure_classifies_and_cleans_up_exact_sandbox(self) -> None:
        state = FakeApiState()
        state.probe_exit_code = 1
        srv, url = start_fake_api(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        runner = self._make_runner(url)
        res = runner.run_iteration("soak")
        self.assertFalse(res.ok)
        self.assertEqual(res.failure_class, "probe_failed")
        self.assertEqual(res.failed_step, "probe")
        self.assertTrue(res.cleanup_ok)
        self.assertEqual(state.deleted_ids, ["env-1"])
        self.assertIn("env-unrelated", state.live_envs)

    def test_network_drop_after_create_classifies_type_error_and_cleans_up_by_exact_name(self) -> None:
        state = FakeApiState()
        state.create_drop_after_record = True
        srv, url = start_fake_api(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        runner = self._make_runner(url)
        res = runner.run_iteration("soak")
        self.assertFalse(res.ok)
        self.assertEqual(res.failure_class, "TypeError")
        self.assertEqual(res.failed_step, "create")
        self.assertTrue(res.cleanup_ok)
        self.assertEqual(state.deleted_ids, ["env-1"])
        self.assertIn("env-unrelated", state.live_envs)

    def test_create_timeout_classifies_step_timeout_and_cleans_up_late_sandbox(self) -> None:
        state = FakeApiState()
        state.create_delay_s = 0.25
        srv, url = start_fake_api(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        runner = self._make_runner(url, create_timeout_s=0.1)
        res = runner.run_iteration("soak")
        self.assertFalse(res.ok)
        self.assertEqual(res.failure_class, "step_timeout")
        self.assertEqual(res.failed_step, "create")
        # Wait briefly for late create thread and drain.
        time.sleep(0.25)
        pending = runner.drain_pending_cleanups()
        self.assertEqual(pending, 0)
        self.assertEqual(set(state.deleted_ids), {"env-1"})
        self.assertNotIn("env-1", state.live_envs)
        self.assertIn("env-unrelated", state.live_envs)

    def test_delete_failure_classifies_cleanup_failed_and_drain_recovers(self) -> None:
        state = FakeApiState()
        state.delete_failures_remaining = 1
        srv, url = start_fake_api(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        runner = self._make_runner(url)
        res = runner.run_iteration("soak")
        self.assertFalse(res.ok)
        self.assertEqual(res.failure_class, "cleanup_failed")
        self.assertEqual(res.failed_step, "cleanup")
        self.assertFalse(res.cleanup_ok)
        self.assertEqual(runner.pending_cleanup_count(), 1)
        self.assertEqual(runner.drain_pending_cleanups(), 0)
        self.assertEqual(state.deleted_ids, ["env-1"])

    def test_redirect_refused_as_type_error(self) -> None:
        state = FakeApiState()
        state.create_redirect_url = "http://127.0.0.1:9/leak"
        srv, url = start_fake_api(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        runner = self._make_runner(url)
        res = runner.run_iteration("soak")
        self.assertFalse(res.ok)
        self.assertEqual(res.failure_class, "TypeError")

    def test_cli_until_file_soak_plus_concurrent_burst_passes_and_writes_summary(self) -> None:
        state = FakeApiState()
        state.create_delay_s = 0.05
        srv, url = start_fake_api(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        with tempfile.TemporaryDirectory() as td:
            key_file = Path(td) / "api-key"
            key_file.write_text("cw_" + ("2" * 64) + "\n", encoding="utf-8")
            until_file = Path(td) / "rollout-done"
            summary_file = Path(td) / "summary.json"

            def _signal_done() -> None:
                time.sleep(0.25)
                until_file.write_text("done\n", encoding="utf-8")

            stopper = threading.Thread(target=_signal_done, daemon=True)
            stopper.start()

            rc_code = soak.main(
                [
                    "--api-url",
                    url,
                    "--api-key-file",
                    str(key_file),
                    "--until-file",
                    str(until_file),
                    "--interval-seconds",
                    "0.05",
                    "--burst-concurrency",
                    "3",
                    "--burst-rounds",
                    "1",
                    "--p99-create-budget-seconds",
                    "5.0",
                    "--summary-json",
                    str(summary_file),
                ]
            )
            self.assertEqual(rc_code, 0)
            self.assertGreaterEqual(state.max_concurrent_creates, 2)
            self.assertEqual(list(state.live_envs.keys()), ["env-unrelated"])

            summary = json.loads(summary_file.read_text(encoding="utf-8"))
            self.assertTrue(summary["gate"]["ok"])
            self.assertEqual(summary["gate"]["failed_runs"], 0)
            self.assertGreaterEqual(summary["gate"]["total_runs"], 4)

    def test_default_image_is_canonical_warm_pool_alias(self) -> None:
        self.assertIn(
            soak.DEFAULT_IMAGE,
            ("workspace", "codewiresh/workspace", "ghcr.io/codewiresh/workspace"),
        )
        self.assertNotIn(":latest", soak.DEFAULT_IMAGE)


if __name__ == "__main__":
    unittest.main()
