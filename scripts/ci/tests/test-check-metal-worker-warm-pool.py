#!/usr/bin/env python3
"""Unit and contract tests for scripts/ci/verify/check-metal-worker-warm-pool.py (#8109)."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "ci" / "verify" / "check-metal-worker-warm-pool.py"
SMOKE_WRAPPER = ROOT / "scripts" / "ci" / "verify" / "runtime-dev-smoke.sh"

SPEC = importlib.util.spec_from_file_location("check_metal_worker_warm_pool", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
GATE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = GATE
SPEC.loader.exec_module(GATE)

HEALTHY_METRICS = """\
# HELP metal_worker_warm_pool_target_total Configured target count
# TYPE metal_worker_warm_pool_target_total gauge
metal_worker_warm_pool_target_total 8
# TYPE metal_worker_warm_pool_standby_ready gauge
metal_worker_warm_pool_standby_ready 8
# TYPE metal_worker_warm_pool_boot_successes_total counter
metal_worker_warm_pool_boot_successes_total 8
# TYPE metal_worker_warm_pool_boot_failures_total counter
metal_worker_warm_pool_boot_failures_total 0
# TYPE metal_worker_warm_pool_consecutive_boot_failures gauge
metal_worker_warm_pool_consecutive_boot_failures 0
"""

EACCES_REGRESSION_METRICS = """\
metal_worker_warm_pool_target_total 8
metal_worker_warm_pool_standby_ready 0
metal_worker_warm_pool_boot_successes_total 0
metal_worker_warm_pool_boot_failures_total 4
metal_worker_warm_pool_consecutive_boot_failures 4
"""

DISABLED_METRICS = """\
metal_worker_warm_pool_target_total 0
metal_worker_warm_pool_standby_ready 0
metal_worker_warm_pool_boot_successes_total 0
metal_worker_warm_pool_boot_failures_total 0
metal_worker_warm_pool_consecutive_boot_failures 0
"""


class WarmPoolMetricsEvaluationTests(unittest.TestCase):
    def test_healthy_metrics_pass(self) -> None:
        parsed = GATE.parse_prometheus_metrics(HEALTHY_METRICS)
        result = GATE.evaluate_metrics(parsed)
        self.assertTrue(result.ok, result.summary)
        self.assertIn("standby_ready=8", result.summary)

    def test_selinux_eacces_regression_fails_closed(self) -> None:
        parsed = GATE.parse_prometheus_metrics(EACCES_REGRESSION_METRICS)
        result = GATE.evaluate_metrics(parsed)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "no_successful_standby_boot")

    def test_consecutive_failures_after_prior_boot_fail_closed(self) -> None:
        metrics = GATE.parse_prometheus_metrics(
            """\
metal_worker_warm_pool_target_total 8
metal_worker_warm_pool_standby_ready 3
metal_worker_warm_pool_boot_successes_total 5
metal_worker_warm_pool_boot_failures_total 2
metal_worker_warm_pool_consecutive_boot_failures 2
"""
        )
        result = GATE.evaluate_metrics(metrics, max_consecutive_failures=0)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "consecutive_boot_failures")

    def test_insufficient_standby_ready_fails_closed(self) -> None:
        metrics = GATE.parse_prometheus_metrics(
            """\
metal_worker_warm_pool_target_total 8
metal_worker_warm_pool_standby_ready 0
metal_worker_warm_pool_boot_successes_total 8
metal_worker_warm_pool_boot_failures_total 0
metal_worker_warm_pool_consecutive_boot_failures 0
"""
        )
        result = GATE.evaluate_metrics(metrics, min_standby_ready=1)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "insufficient_standby_ready")

        saturated_ok = GATE.evaluate_metrics(metrics, min_standby_ready=0)
        self.assertTrue(saturated_ok.ok)

    def test_missing_metrics_fail_closed(self) -> None:
        parsed = GATE.parse_prometheus_metrics("metal_worker_warm_pool_target_total 8\n")
        result = GATE.evaluate_metrics(parsed)
        self.assertFalse(result.ok)
        self.assertIn("missing_metrics=", result.reason)

    def test_disabled_warm_pool_rejected_by_default_and_allowed_when_opted_in(self) -> None:
        parsed = GATE.parse_prometheus_metrics(DISABLED_METRICS)
        self.assertFalse(GATE.evaluate_metrics(parsed).ok)
        self.assertTrue(GATE.evaluate_metrics(parsed, allow_disabled=True).ok)


class WarmPoolHttpContractTests(unittest.TestCase):
    def test_cli_against_live_http_server_polling_to_ready(self) -> None:
        state = {"calls": 0}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                state["calls"] += 1
                if self.path == "/v1/readyz":
                    if state["calls"] <= 2:
                        body = json.dumps(
                            {
                                "ready": False,
                                "warm_pool_configured": True,
                                "target_total": 8,
                                "standby_ready": 0,
                                "boot_successes_total": 0,
                                "boot_failures_total": 1,
                                "consecutive_boot_failures": 1,
                                "reason": "warm_pool_boot_failing",
                            }
                        ).encode("utf-8")
                        self.send_response(503)
                    else:
                        body = json.dumps(
                            {
                                "ready": True,
                                "warm_pool_configured": True,
                                "target_total": 8,
                                "standby_ready": 4,
                                "boot_successes_total": 4,
                                "boot_failures_total": 1,
                                "consecutive_boot_failures": 0,
                                "reason": "ok",
                            }
                        ).encode("utf-8")
                        self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path == "/metrics":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; version=0.0.4")
                    self.end_headers()
                    self.wfile.write(HEALTHY_METRICS.encode("utf-8"))
                    return

                self.send_response(404)
                self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Immediate check fails closed on 503.
            fail_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--readyz-url",
                    f"http://127.0.0.1:{port}/v1/readyz",
                    "--metrics-url",
                    f"http://127.0.0.1:{port}/metrics",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_proc.returncode, 1)
            self.assertIn("[metal-worker-gate] FAIL", fail_proc.stderr)

            # Polling converges once worker reports ready.
            ok_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--readyz-url",
                    f"http://127.0.0.1:{port}/v1/readyz",
                    "--metrics-url",
                    f"http://127.0.0.1:{port}/metrics",
                    "--wait-seconds",
                    "5",
                    "--poll-interval",
                    "0.05",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            self.assertIn("[metal-worker-gate] PASS", ok_proc.stdout)
        finally:
            server.shutdown()
            server.server_close()

    def test_runtime_dev_smoke_wrapper_enforces_metal_worker_gate_when_configured(self) -> None:
        tmp_parent = ROOT / ".tmp"
        tmp_parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=tmp_parent) as tmpdir:
            root = Path(tmpdir)
            verify_dir = root / "scripts" / "ci" / "verify"
            smoke_dir = root / "scripts" / "runtime" / "dev"
            verify_dir.mkdir(parents=True)
            smoke_dir.mkdir(parents=True)

            wrapper_copy = verify_dir / "runtime-dev-smoke.sh"
            wrapper_copy.write_text(SMOKE_WRAPPER.read_text(encoding="utf-8"), encoding="utf-8")
            wrapper_copy.chmod(0o755)

            gate_copy = verify_dir / "check-metal-worker-warm-pool.py"
            gate_copy.write_text(SCRIPT.read_text(encoding="utf-8"), encoding="utf-8")
            gate_copy.chmod(0o755)

            stub_smoke = smoke_dir / "smoke-dev.sh"
            stub_smoke.write_text("#!/usr/bin/env bash\necho STUB_SMOKE_RAN\n", encoding="utf-8")
            stub_smoke.chmod(0o755)

            bad_metrics = root / "bad.prom"
            bad_metrics.write_text(EACCES_REGRESSION_METRICS, encoding="utf-8")
            good_metrics = root / "good.prom"
            good_metrics.write_text(HEALTHY_METRICS, encoding="utf-8")

            base_env = {
                **os.environ,
                "CODEWIRE_SERVER_URL": "https://dev.example.invalid",
                "EXPECTED_CODEWIRE_DEV_SERVER_URL": "https://dev.example.invalid",
                "SMOKE_SKIP_KUBE": "1",
            }

            # Failing warm-pool metrics must block smoke-dev.sh from running.
            fail_proc = subprocess.run(
                [str(wrapper_copy)],
                env={**base_env, "CW_METAL_WORKER_METRICS_FILE": str(bad_metrics)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_proc.returncode, 1)
            self.assertNotIn("STUB_SMOKE_RAN", fail_proc.stdout)
            self.assertIn("[metal-worker-gate] FAIL", fail_proc.stderr)

            # Healthy warm-pool metrics allow smoke-dev.sh to run.
            ok_proc = subprocess.run(
                [str(wrapper_copy)],
                env={**base_env, "CW_METAL_WORKER_METRICS_FILE": str(good_metrics)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            self.assertIn("STUB_SMOKE_RAN", ok_proc.stdout)


if __name__ == "__main__":
    unittest.main()
