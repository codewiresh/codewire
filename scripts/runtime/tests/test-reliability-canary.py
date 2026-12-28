#!/usr/bin/env python3
"""Unit tests for scripts/runtime/dev/reliability-canary.py (codewire#7837)."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

MODULE_PATH = (
    Path(__file__).resolve().parents[1] / "dev" / "reliability-canary.py"
)
SPEC = importlib.util.spec_from_file_location("reliability_canary", MODULE_PATH)
assert SPEC and SPEC.loader
rc = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = rc
SPEC.loader.exec_module(rc)

GOOD_HASH = "a" * 64
GOOD_STDOUT_B64 = base64.b64encode(
    f"RELIABILITY_OK hash={GOOD_HASH}\n".encode("utf-8")
).decode("ascii")


class FakeConnectState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.calls: list[tuple[str, dict, str]] = []
        self.create_delay_s = 0.0
        self.create_state = "ENVIRONMENT_STATE_RUNNING"
        self.poll_states: list[str] = []
        self.exec_exit_code = 0
        self.exec_stdout_b64 = GOOD_STDOUT_B64
        self.delete_failures_remaining = 0
        self.deleted_ids: list[str] = []
        self.listed_environments: list[dict] = []
        self.list_calls: list[dict] = []


def start_fake_server(state: FakeConnectState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8")) if raw else {}
            auth = self.headers.get("Authorization") or ""
            with state.lock:
                state.calls.append((self.path, payload, auth))

            if self.path.endswith("/ListOrganizations"):
                self._reply(200, {"organizations": [{"organization": {"id": "org-smoke"}}]})
                return

            if self.path.endswith("/ListEnvironments"):
                with state.lock:
                    state.list_calls.append(payload)
                    envs = list(state.listed_environments)
                self._reply(200, {"environments": envs})
                return

            if self.path.endswith("/CreateEnvironment"):
                ps = payload.get("projectSpec")
                if (
                    not isinstance(ps, dict)
                    or ps.get("schemaVersion") != 1
                    or ps.get("workingDirectory") != "/workspace"
                    or not ps.get("image")
                ):
                    self._reply(
                        400,
                        {
                            "code": "invalid_argument",
                            "message": "project_spec(schema_version=1, image=..., working_directory=/workspace) is required",
                        },
                    )
                    return
                if state.create_delay_s > 0:
                    time.sleep(state.create_delay_s)
                self._reply(
                    200,
                    {
                        "environment": {
                            "id": "env-123",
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

            if self.path.endswith("/Exec"):
                resp: dict = {"stdout": state.exec_stdout_b64}
                if state.exec_exit_code != 0:
                    resp["exitCode"] = state.exec_exit_code
                self._reply(200, resp)
                return

            if self.path.endswith("/DeleteEnvironment"):
                with state.lock:
                    if state.delete_failures_remaining > 0:
                        state.delete_failures_remaining -= 1
                        fail = True
                    else:
                        fail = False
                        state.deleted_ids.append(str(payload.get("environmentId")))
                if fail:
                    self._reply(503, {"code": "unavailable", "message": "temporary error"})
                else:
                    self._reply(200, {})
                return

            self._reply(404, {"code": "not_found", "message": "unknown procedure"})

        def _reply(self, code: int, obj: dict) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header(
                "traceparent",
                "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


class ReliabilityCanaryTests(unittest.TestCase):
    def test_happy_path_with_poll_and_key_hot_reload_and_metrics_http(self) -> None:
        state = FakeConnectState()
        state.create_state = "ENVIRONMENT_STATE_CREATING"
        state.poll_states = ["ENVIRONMENT_STATE_CREATING", "ENVIRONMENT_STATE_RUNNING"]
        srv, url = start_fake_server(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("cw_test_key_v1\n", encoding="utf-8")
            metrics = rc.CanaryMetrics("prod")
            client = rc.ConnectClient(url, rc.ApiKeySource(str(key_file)))
            canary = rc.ReliabilityCanary(
                client,
                metrics,
                poll_interval_s=0.02,
            )

            res1 = canary.run_tick()
            self.assertEqual(res1.outcome, "ok")
            self.assertEqual(res1.environment_id, "env-123")
            self.assertEqual(state.deleted_ids, ["env-123"])
            self.assertEqual(metrics.consecutive_failures, 0)
            self.assertEqual(metrics.last_check_ok, 1)

            # Rotate key file and bump mtime; verify hot-reload without restart.
            time.sleep(0.01)
            key_file.write_text("cw_test_key_v2\n", encoding="utf-8")
            state.create_state = "ENVIRONMENT_STATE_RUNNING"
            res2 = canary.run_tick()
            self.assertEqual(res2.outcome, "ok")
            self.assertEqual(state.calls[-1][2], "Bearer cw_test_key_v2")

            # Verify /metrics and /-/healthy HTTP exposition.
            exp_srv = ThreadingHTTPServer(
                ("127.0.0.1", 0), rc.make_http_handler(metrics)
            )
            threading.Thread(target=exp_srv.serve_forever, daemon=True).start()
            self.addCleanup(exp_srv.shutdown)
            self.addCleanup(exp_srv.server_close)
            base = f"http://127.0.0.1:{exp_srv.server_address[1]}"
            with urllib.request.urlopen(f"{base}/-/healthy", timeout=2) as r:
                self.assertEqual(r.status, 200)
            with urllib.request.urlopen(f"{base}/metrics", timeout=2) as r:
                text = r.read().decode("utf-8")
            self.assertIn('codewire_reliability_canary_last_check_ok{target="prod"} 1', text)
            self.assertIn('codewire_reliability_canary_checks_total{target="prod",outcome="ok"} 2', text)
            self.assertNotIn("cw_test_key", text)

    def test_probe_failure_still_deletes_exact_environment_and_increments_failures(self) -> None:
        state = FakeConnectState()
        state.exec_stdout_b64 = base64.b64encode(b"corrupted output\n").decode("ascii")
        srv, url = start_fake_server(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("cw_test_key\n", encoding="utf-8")
            metrics = rc.CanaryMetrics("prod")
            canary = rc.ReliabilityCanary(
                rc.ConnectClient(url, rc.ApiKeySource(str(key_file))),
                metrics,
            )

            res = canary.run_tick()
            self.assertEqual(res.outcome, "probe_error")
            self.assertEqual(state.deleted_ids, ["env-123"])
            self.assertEqual(metrics.consecutive_failures, 1)
            self.assertEqual(metrics.last_check_ok, 0)

    def test_delete_failure_queues_exact_id_and_drains_on_next_tick(self) -> None:
        state = FakeConnectState()
        state.delete_failures_remaining = 1
        srv, url = start_fake_server(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("cw_test_key\n", encoding="utf-8")
            metrics = rc.CanaryMetrics("prod")
            canary = rc.ReliabilityCanary(
                rc.ConnectClient(url, rc.ApiKeySource(str(key_file))),
                metrics,
            )

            res1 = canary.run_tick()
            self.assertEqual(res1.outcome, "destroy_error")
            self.assertEqual(canary.pending_cleanup_count(), 1)
            self.assertEqual(state.deleted_ids, [])

            # Next tick drains the queued exact ID first, then runs its own check.
            res2 = canary.run_tick()
            self.assertEqual(res2.outcome, "ok")
            self.assertEqual(canary.pending_cleanup_count(), 0)
            self.assertEqual(state.deleted_ids, ["env-123", "env-123"])

    def test_create_timeout_enqueues_late_completion_for_exact_id_delete(self) -> None:
        state = FakeConnectState()
        state.create_delay_s = 0.25
        srv, url = start_fake_server(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("cw_test_key\n", encoding="utf-8")
            metrics = rc.CanaryMetrics("prod")
            canary = rc.ReliabilityCanary(
                rc.ConnectClient(url, rc.ApiKeySource(str(key_file))),
                metrics,
                create_timeout_s=0.08,
            )

            res = canary.run_tick()
            self.assertEqual(res.outcome, "create_timeout")
            # Wait for background CreateEnvironment thread to receive late response.
            time.sleep(0.3)
            self.assertEqual(canary.pending_cleanup_count(), 1)
            canary.drain_late_cleanups()
            self.assertEqual(canary.pending_cleanup_count(), 0)
            self.assertEqual(state.deleted_ids, ["env-123"])

    def test_leaked_sandbox_self_sweep_scopes_to_org_prefix_and_age(self) -> None:
        state = FakeConnectState()
        now_unix = 1_800_000_000.0
        old_ts = "2027-01-15T07:50:00Z"  # 600s before now_unix (10m old)
        recent_ts = "2027-01-15T07:58:00Z"  # 120s before now_unix (2m old)
        state.listed_environments = [
            {
                "id": "env-leaked-old",
                "orgId": "org-smoke",
                "name": "reliability-canary-1799999400000-abcd",
                "state": "ENVIRONMENT_STATE_CREATING",
                "createdAt": old_ts,
            },
            {
                "id": "env-leaked-recent",
                "orgId": "org-smoke",
                "name": "reliability-canary-1799999880000-ef01",
                "state": "ENVIRONMENT_STATE_RUNNING",
                "createdAt": recent_ts,
            },
            {
                "id": "env-non-canary",
                "orgId": "org-smoke",
                "name": "user-sandbox-1234",
                "state": "ENVIRONMENT_STATE_RUNNING",
                "createdAt": old_ts,
            },
            {
                "id": "env-other-org",
                "orgId": "org-other",
                "name": "reliability-canary-1799999400000-9999",
                "state": "ENVIRONMENT_STATE_RUNNING",
                "createdAt": old_ts,
            },
            {
                "id": "env-already-destroying",
                "orgId": "org-smoke",
                "name": "reliability-canary-1799999400000-8888",
                "state": "ENVIRONMENT_STATE_DESTROYING",
                "createdAt": old_ts,
            },
            {
                "id": "env-missing-ts",
                "orgId": "org-smoke",
                "name": "reliability-canary-1799999400000-7777",
                "state": "ENVIRONMENT_STATE_RUNNING",
            },
        ]
        srv, url = start_fake_server(state)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        mono_now = [100.0]

        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("cw_test_key\n", encoding="utf-8")
            metrics = rc.CanaryMetrics("prod")
            canary = rc.ReliabilityCanary(
                rc.ConnectClient(url, rc.ApiKeySource(str(key_file))),
                metrics,
                leak_sweep_min_age_s=300.0,
                leak_sweep_interval_s=300.0,
                clock=lambda: mono_now[0],
                wall_clock=lambda: now_unix,
            )

            # Startup sweep runs on first tick and deletes ONLY env-leaked-old.
            res1 = canary.run_tick()
            self.assertEqual(res1.outcome, "ok")
            self.assertEqual(len(state.list_calls), 1)
            self.assertEqual(state.list_calls[0]["orgId"], "org-smoke")
            self.assertEqual(state.deleted_ids, ["env-leaked-old", "env-123"])
            self.assertEqual(metrics.leaked_swept_total, 1)
            self.assertIn(
                'codewire_reliability_canary_leaked_swept_total{target="prod"} 1',
                metrics.render_prometheus(),
            )

            # Next tick within 5m does NOT re-sweep.
            mono_now[0] += 60.0
            canary.run_tick()
            self.assertEqual(len(state.list_calls), 1)

            # After 5m interval, periodic sweep runs again.
            mono_now[0] += 300.0
            state.listed_environments = [
                {
                    "id": "env-leaked-second",
                    "orgId": "org-smoke",
                    "name": "reliability-canary-1799999400000-cafe",
                    "state": "ENVIRONMENT_STATE_RUNNING",
                    "createdAt": old_ts,
                }
            ]
            canary.run_tick()
            self.assertEqual(len(state.list_calls), 2)
            self.assertIn("env-leaked-second", state.deleted_ids)
            self.assertEqual(metrics.leaked_swept_total, 2)


if __name__ == "__main__":
    unittest.main()
