#!/usr/bin/env python3
"""Continuous 1-minute sandbox reliability canary & Dev soak probe (codewire#7837).

Pure Python 3 stdlib (zero third-party packages) so the exact same implementation
runs both:
  1. In-cluster on `python:3.13-alpine` exporting Prometheus metrics on `/metrics`
     and `/healthz` (`--serve --port 9808 --api-key-file /run/secrets/...`).
  2. On developer workstations or CI soak runs via `with-dev-smoke-auth.sh`
     (`--once` or `--duration-seconds 2700 --api-url https://codewire-dev.sh`).

Safety invariants:
  - Never prints, logs, or exposes API key material.
  - Deletes exact `environment_id` values it created, plus a strictly scoped
    startup and periodic self-sweep of leaked sandboxes in the canary org whose
    name starts with `reliability-canary-` and whose age exceeds 5 minutes
    (never touches other orgs, non-canary names, or in-flight sandboxes).
  - Sets `ttlSeconds: 600` (10m server-side backstop) on every sandbox it creates
    and retries failed/late cleanups by exact ID for up to 5 minutes, plus drains
    on SIGTERM/SIGINT before exiting.
"""

from __future__ import annotations

import argparse
import base64
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import sys
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.request

PROBE_COMMAND = " && ".join(
    [
        "set -e",
        "f=/tmp/reliability-payload",
        'head -c 1048576 /dev/urandom > "$f"',
        'h() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d" " -f1; }',
        'a=$(h "$f")',
        'b=$(h "$f")',
        '[ -n "$a" ]',
        '[ "$a" = "$b" ]',
        'rm -f "$f"',
        'echo "RELIABILITY_OK hash=$a"',
    ]
)

RELIABILITY_OK_RE = re.compile(r"RELIABILITY_OK hash=[0-9a-f]{64}\b")
CANARY_NAME_PREFIX = "reliability-canary-"
DEFAULT_LEAK_SWEEP_MIN_AGE_S = 300.0
DEFAULT_LEAK_SWEEP_INTERVAL_S = 300.0
MAX_LEAK_SWEEP_PAGES = 5
MAX_LEAK_SWEEP_DELETES_PER_PASS = 32

DESTROYING_OR_DESTROYED_STATES = frozenset(
    {
        "ENVIRONMENT_STATE_DESTROYING",
        "ENVIRONMENT_STATE_DESTROYED",
        11,
        12,
    }
)

OUTCOMES = (
    "ok",
    "org_error",
    "create_timeout",
    "create_error",
    "probe_timeout",
    "probe_error",
    "destroy_timeout",
    "destroy_error",
)
STEPS = ("create", "probe", "destroy", "total")
HISTOGRAM_BUCKETS = (0.25, 0.5, 0.75, 1.0, 2.0, 5.0, 10.0, 15.0, 20.0, 30.0)

TERMINAL_ERROR_STATES = frozenset(
    {
        "ENVIRONMENT_STATE_BUILD_FAILED",
        "ENVIRONMENT_STATE_ERROR",
        "ENVIRONMENT_STATE_DESTROYING",
        "ENVIRONMENT_STATE_DESTROYED",
    }
)


class StepFailure(Exception):
    def __init__(self, outcome: str, message: str, trace_id: str = "") -> None:
        super().__init__(message)
        self.outcome = outcome
        self.trace_id = trace_id


class ConnectHttpError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        trace_id: str = "",
    ) -> None:
        super().__init__(f"HTTP {status} ({code}): {message}")
        self.status = status
        self.code = code
        self.trace_id = trace_id


def _extract_trace_id(headers: Any) -> str:
    if headers is None:
        return ""
    tp = headers.get("traceparent") or ""
    parts = tp.split("-")
    if len(parts) >= 2 and len(parts[1]) == 32:
        return parts[1]
    return headers.get("x-trace-id") or ""


class ApiKeySource:
    """Loads the API key from a file (hot-reloaded on update) or environment."""

    def __init__(self, api_key_file: str | None) -> None:
        self._path = Path(api_key_file) if api_key_file else None
        self._cached_mtime_ns: int | None = None
        self._cached_key: str = ""

    def get(self) -> str:
        if self._path is not None:
            st = self._path.stat()
            if self._cached_mtime_ns != st.st_mtime_ns or not self._cached_key:
                raw = self._path.read_text(encoding="utf-8").strip()
                if not raw:
                    raise RuntimeError(f"API key file {self._path} is empty")
                self._cached_key = raw
                self._cached_mtime_ns = st.st_mtime_ns
            return self._cached_key

        for var in (
            "CODEWIRE_PROD_SMOKE_API_KEY",
            "CODEWIRE_DEV_SMOKE_API_KEY",
            "CODEWIRE_API_KEY",
        ):
            val = os.environ.get(var, "").strip()
            if val:
                return val
        raise RuntimeError(
            "missing API key: pass --api-key-file or set CODEWIRE_API_KEY"
        )


class ConnectClient:
    def __init__(
        self,
        api_url: str,
        key_source: ApiKeySource,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self._key_source = key_source
        self._ssl_context = ssl_context
        if self.api_url.startswith("https://") and self._ssl_context is None:
            self._ssl_context = ssl.create_default_context()

    def call(
        self,
        procedure: str,
        payload: dict[str, Any],
        timeout_s: float,
    ) -> tuple[dict[str, Any], str]:
        if timeout_s <= 0:
            raise TimeoutError(f"deadline exceeded before {procedure}")
        api_key = self._key_source.get()
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            f"{self.api_url}/{procedure.lstrip('/')}",
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Connect-Protocol-Version": "1",
                "User-Agent": "codewire-reliability-canary/1.0",
            },
        )
        try:
            with urllib.request.urlopen(
                req,
                timeout=max(0.1, timeout_s),
                context=self._ssl_context,
            ) as resp:
                raw = resp.read()
                trace_id = _extract_trace_id(resp.headers)
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                return parsed, trace_id
        except urllib.error.HTTPError as exc:
            try:
                trace_id = _extract_trace_id(exc.headers)
                code = f"http_{exc.code}"
                msg = exc.reason or "HTTP error"
                try:
                    err_raw = exc.read()
                    if err_raw:
                        err_json = json.loads(err_raw.decode("utf-8", errors="replace"))
                        if isinstance(err_json, dict):
                            code = str(err_json.get("code") or code)
                            msg = str(err_json.get("message") or msg)[:240]
                except Exception:
                    pass
                raise ConnectHttpError(exc.code, code, msg, trace_id) from None
            finally:
                exc.close()
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                raise TimeoutError(f"{procedure} timed out") from None
            raise


class CanaryMetrics:
    """Thread-safe Prometheus metrics registry with strictly bounded label sets."""

    def __init__(self, target: str) -> None:
        self.target = target
        self._lock = threading.Lock()
        self.has_run = False
        self.last_check_ok = 0
        self.consecutive_failures = 0
        self.last_run_ts = 0.0
        self.last_success_ts = 0.0
        self.inline_fallbacks_total = 0
        self.leaked_swept_total = 0
        self.pending_late_cleanups = 0
        self.checks_total: dict[str, int] = {o: 0 for o in OUTCOMES}
        self.hist_buckets: dict[str, list[int]] = {
            s: [0] * len(HISTOGRAM_BUCKETS) for s in STEPS
        }
        self.hist_count: dict[str, int] = {s: 0 for s in STEPS}
        self.hist_sum: dict[str, float] = {s: 0.0 for s in STEPS}

    def observe_step(self, step: str, duration_s: float) -> None:
        d = max(0.0, duration_s)
        with self._lock:
            self.hist_count[step] += 1
            self.hist_sum[step] += d
            buckets = self.hist_buckets[step]
            for idx, bound in enumerate(HISTOGRAM_BUCKETS):
                if d <= bound:
                    buckets[idx] += 1

    def record_tick(
        self,
        outcome: str,
        now_unix_s: float,
        inline_fallback: bool,
        pending_cleanups: int,
    ) -> None:
        with self._lock:
            self.has_run = True
            self.last_run_ts = now_unix_s
            self.pending_late_cleanups = pending_cleanups
            key = outcome if outcome in self.checks_total else "create_error"
            self.checks_total[key] += 1
            if inline_fallback:
                self.inline_fallbacks_total += 1
            if outcome == "ok":
                self.last_check_ok = 1
                self.consecutive_failures = 0
                self.last_success_ts = now_unix_s
            else:
                self.last_check_ok = 0
                self.consecutive_failures += 1

    def set_pending_cleanups(self, count: int) -> None:
        with self._lock:
            self.pending_late_cleanups = count

    def record_leaked_swept(self, count: int) -> None:
        if count <= 0:
            return
        with self._lock:
            self.leaked_swept_total += count

    def render_prometheus(self) -> str:
        t = self.target.replace("\\", "\\\\").replace('"', '\\"')
        with self._lock:
            lines = [
                "# HELP codewire_reliability_canary_last_check_ok 1 if the most recent 1-minute canary check passed all steps.",
                "# TYPE codewire_reliability_canary_last_check_ok gauge",
                f'codewire_reliability_canary_last_check_ok{{target="{t}"}} {self.last_check_ok}',
                "# HELP codewire_reliability_canary_consecutive_failures Consecutive failed 1-minute canary checks.",
                "# TYPE codewire_reliability_canary_consecutive_failures gauge",
                f'codewire_reliability_canary_consecutive_failures{{target="{t}"}} {self.consecutive_failures}',
                "# HELP codewire_reliability_canary_pending_late_cleanups Exact environment IDs queued for retry deletion.",
                "# TYPE codewire_reliability_canary_pending_late_cleanups gauge",
                f'codewire_reliability_canary_pending_late_cleanups{{target="{t}"}} {self.pending_late_cleanups}',
                "# HELP codewire_reliability_canary_inline_fallbacks_total Creates taking >10s (inline warm fallback to Temporal or cold).",
                "# TYPE codewire_reliability_canary_inline_fallbacks_total counter",
                f'codewire_reliability_canary_inline_fallbacks_total{{target="{t}"}} {self.inline_fallbacks_total}',
                "# HELP codewire_reliability_canary_leaked_swept_total Leaked canary-prefixed sandboxes (>5m old) deleted by self-sweep.",
                "# TYPE codewire_reliability_canary_leaked_swept_total counter",
                f'codewire_reliability_canary_leaked_swept_total{{target="{t}"}} {self.leaked_swept_total}',
            ]
            if self.has_run:
                lines.extend(
                    [
                        "# HELP codewire_reliability_canary_last_run_timestamp_seconds Unix timestamp of most recent completed check.",
                        "# TYPE codewire_reliability_canary_last_run_timestamp_seconds gauge",
                        f'codewire_reliability_canary_last_run_timestamp_seconds{{target="{t}"}} {self.last_run_ts:.3f}',
                    ]
                )
            if self.last_success_ts > 0:
                lines.extend(
                    [
                        "# HELP codewire_reliability_canary_last_success_timestamp_seconds Unix timestamp of most recent passing check.",
                        "# TYPE codewire_reliability_canary_last_success_timestamp_seconds gauge",
                        f'codewire_reliability_canary_last_success_timestamp_seconds{{target="{t}"}} {self.last_success_ts:.3f}',
                    ]
                )
            lines.extend(
                [
                    "# HELP codewire_reliability_canary_checks_total Total canary checks by bounded outcome.",
                    "# TYPE codewire_reliability_canary_checks_total counter",
                ]
            )
            for outcome in OUTCOMES:
                lines.append(
                    f'codewire_reliability_canary_checks_total{{target="{t}",outcome="{outcome}"}} {self.checks_total[outcome]}'
                )
            lines.extend(
                [
                    "# HELP codewire_reliability_canary_step_duration_seconds Step latency histogram in seconds.",
                    "# TYPE codewire_reliability_canary_step_duration_seconds histogram",
                ]
            )
            for step in STEPS:
                for idx, bound in enumerate(HISTOGRAM_BUCKETS):
                    lines.append(
                        f'codewire_reliability_canary_step_duration_seconds_bucket{{target="{t}",step="{step}",le="{bound}"}} {self.hist_buckets[step][idx]}'
                    )
                lines.append(
                    f'codewire_reliability_canary_step_duration_seconds_bucket{{target="{t}",step="{step}",le="+Inf"}} {self.hist_count[step]}'
                )
                lines.append(
                    f'codewire_reliability_canary_step_duration_seconds_sum{{target="{t}",step="{step}"}} {self.hist_sum[step]:.6f}'
                )
                lines.append(
                    f'codewire_reliability_canary_step_duration_seconds_count{{target="{t}",step="{step}"}} {self.hist_count[step]}'
                )
            return "\n".join(lines) + "\n"


@dataclass
class TickResult:
    outcome: str
    environment_id: str = ""
    create_ms: int = 0
    probe_ms: int = 0
    destroy_ms: int = 0
    total_ms: int = 0
    inline_fallback: bool = False
    trace_id: str = ""
    detail: str = ""


@dataclass
class LateCleanupItem:
    org_id: str
    environment_id: str
    expire_monotonic: float


class ReliabilityCanary:
    def __init__(
        self,
        client: ConnectClient,
        metrics: CanaryMetrics,
        *,
        configured_org_id: str = "",
        image: str = "workspace",
        create_timeout_s: float = 20.0,
        probe_timeout_s: float = 15.0,
        destroy_timeout_s: float = 15.0,
        poll_interval_s: float = 0.4,
        sandbox_ttl_s: int = 600,
        late_cleanup_ttl_s: float = 300.0,
        leak_sweep_min_age_s: float = DEFAULT_LEAK_SWEEP_MIN_AGE_S,
        leak_sweep_interval_s: float = DEFAULT_LEAK_SWEEP_INTERVAL_S,
        name_prefix: str = CANARY_NAME_PREFIX,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.client = client
        self.metrics = metrics
        self._configured_org_id = configured_org_id.strip()
        self._cached_org_id = self._configured_org_id
        self.image = image.strip() or "workspace"
        self.create_timeout_s = create_timeout_s
        self.probe_timeout_s = probe_timeout_s
        self.destroy_timeout_s = destroy_timeout_s
        self.poll_interval_s = poll_interval_s
        self.sandbox_ttl_s = sandbox_ttl_s
        self.late_cleanup_ttl_s = late_cleanup_ttl_s
        self.leak_sweep_min_age_s = max(0.0, leak_sweep_min_age_s)
        self.leak_sweep_interval_s = max(0.0, leak_sweep_interval_s)
        self.name_prefix = name_prefix or CANARY_NAME_PREFIX
        self._clock = clock
        self._wall_clock = wall_clock

        self._cleanup_lock = threading.Lock()
        self._late_cleanups: deque[LateCleanupItem] = deque(maxlen=64)
        self._active_env: tuple[str, str] | None = None
        self._last_leak_sweep_monotonic: float | None = None

    def pending_cleanup_count(self) -> int:
        with self._cleanup_lock:
            return len(self._late_cleanups)

    def enqueue_late_cleanup(self, org_id: str, env_id: str) -> None:
        if not org_id or not env_id:
            return
        with self._cleanup_lock:
            for item in self._late_cleanups:
                if item.environment_id == env_id:
                    return
            self._late_cleanups.append(
                LateCleanupItem(
                    org_id=org_id,
                    environment_id=env_id,
                    expire_monotonic=self._clock() + self.late_cleanup_ttl_s,
                )
            )
            count = len(self._late_cleanups)
        self.metrics.set_pending_cleanups(count)

    def _delete_exact_once(self, org_id: str, env_id: str, timeout_s: float) -> None:
        try:
            self.client.call(
                "codewire.v1.EnvironmentService/DeleteEnvironment",
                {"orgId": org_id, "environmentId": env_id},
                timeout_s=timeout_s,
            )
        except ConnectHttpError as exc:
            if exc.status == 404 or exc.code == "not_found":
                return
            raise

    def drain_late_cleanups(self, per_call_timeout_s: float = 10.0) -> None:
        with self._cleanup_lock:
            items = list(self._late_cleanups)
            self._late_cleanups.clear()
        now = self._clock()
        remaining: list[LateCleanupItem] = []
        for item in items:
            if now >= item.expire_monotonic:
                continue
            try:
                self._delete_exact_once(
                    item.org_id, item.environment_id, per_call_timeout_s
                )
                self._log(
                    "INFO",
                    "late cleanup deleted sandbox",
                    environment_id=item.environment_id,
                )
            except Exception as exc:
                self._log(
                    "WARN",
                    "late cleanup retry failed",
                    environment_id=item.environment_id,
                    detail=str(exc)[:180],
                )
                remaining.append(item)
        with self._cleanup_lock:
            for item in remaining:
                if len(self._late_cleanups) < 64:
                    self._late_cleanups.append(item)
            count = len(self._late_cleanups)
        self.metrics.set_pending_cleanups(count)

    def drain_all_on_shutdown(self) -> None:
        with self._cleanup_lock:
            active = self._active_env
            self._active_env = None
        if active is not None:
            self.enqueue_late_cleanup(active[0], active[1])
        self.drain_late_cleanups(per_call_timeout_s=10.0)

    @staticmethod
    def _parse_created_at_unix(env: dict[str, Any]) -> float | None:
        raw = env.get("createdAt") or env.get("created_at")
        if not isinstance(raw, str) or not raw.strip():
            return None
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()

    def sweep_leaked_sandboxes(
        self,
        org_id: str | None = None,
        *,
        per_call_timeout_s: float = 10.0,
        reason: str = "periodic",
    ) -> int:
        """Delete leaked canary sandboxes strictly scoped to canary org,
        synthetic prefix, and age > leak_sweep_min_age_s (default 5m)."""
        target_org = (org_id or "").strip()
        if not target_org:
            try:
                target_org = self._resolve_org_id(self._clock() + per_call_timeout_s)
            except Exception as exc:
                self._log(
                    "WARN",
                    "leaked sandbox sweep skipped: failed to resolve org",
                    reason=reason,
                    detail=str(exc)[:180],
                )
                return 0

        now_unix = self._wall_clock()
        with self._cleanup_lock:
            active_env_id = self._active_env[1] if self._active_env is not None else ""

        swept = 0
        page_token = ""
        for _ in range(MAX_LEAK_SWEEP_PAGES):
            payload: dict[str, Any] = {"orgId": target_org, "pageSize": 100}
            if page_token:
                payload["pageToken"] = page_token
            try:
                resp, _ = self.client.call(
                    "codewire.v1.EnvironmentService/ListEnvironments",
                    payload,
                    timeout_s=per_call_timeout_s,
                )
            except Exception as exc:
                self._log(
                    "WARN",
                    "leaked sandbox sweep failed to list environments",
                    reason=reason,
                    detail=str(exc)[:180],
                )
                break

            envs = resp.get("environments") or []
            for env in envs:
                if swept >= MAX_LEAK_SWEEP_DELETES_PER_PASS:
                    break
                if not isinstance(env, dict):
                    continue
                env_id = str(env.get("id") or "").strip()
                env_name = str(env.get("name") or "")
                env_org = str(env.get("orgId") or env.get("org_id") or "").strip()
                env_state = env.get("state")
                if not env_id or env_id == active_env_id:
                    continue
                if env_org and env_org != target_org:
                    continue
                if not env_name.startswith(self.name_prefix):
                    continue
                if env_state in DESTROYING_OR_DESTROYED_STATES:
                    continue
                created_unix = self._parse_created_at_unix(env)
                if created_unix is None:
                    continue
                age_s = now_unix - created_unix
                if age_s <= self.leak_sweep_min_age_s:
                    continue
                try:
                    self._delete_exact_once(target_org, env_id, per_call_timeout_s)
                    swept += 1
                    self._log(
                        "INFO",
                        "leaked sandbox sweep deleted stale canary sandbox",
                        reason=reason,
                        environment_id=env_id,
                        name=env_name,
                        age_s=round(age_s, 1),
                    )
                except Exception as exc:
                    self._log(
                        "WARN",
                        "leaked sandbox sweep delete failed",
                        reason=reason,
                        environment_id=env_id,
                        detail=str(exc)[:180],
                    )
                    self.enqueue_late_cleanup(target_org, env_id)

            if swept >= MAX_LEAK_SWEEP_DELETES_PER_PASS:
                break
            next_token = str(resp.get("nextPageToken") or resp.get("next_page_token") or "").strip()
            if not next_token or next_token == page_token:
                break
            page_token = next_token

        self._last_leak_sweep_monotonic = self._clock()
        if swept > 0:
            self.metrics.record_leaked_swept(swept)
        return swept

    def _maybe_sweep_leaked_sandboxes(self, org_id: str) -> None:
        now = self._clock()
        if (
            self._last_leak_sweep_monotonic is None
            or (now - self._last_leak_sweep_monotonic) >= self.leak_sweep_interval_s
        ):
            reason = "startup" if self._last_leak_sweep_monotonic is None else "periodic"
            self.sweep_leaked_sandboxes(org_id=org_id, per_call_timeout_s=5.0, reason=reason)

    def _resolve_org_id(self, deadline: float) -> str:
        if self._cached_org_id:
            return self._cached_org_id
        rem = deadline - self._clock()
        try:
            resp, trace_id = self.client.call(
                "codewire.v1.OrganizationService/ListOrganizations",
                {},
                timeout_s=min(10.0, rem),
            )
        except Exception as exc:
            trace = getattr(exc, "trace_id", "")
            raise StepFailure("org_error", f"ListOrganizations failed: {exc}", trace) from None

        orgs = resp.get("organizations") or []
        org_ids: list[str] = []
        for entry in orgs:
            if not isinstance(entry, dict):
                continue
            nested = entry.get("organization")
            if isinstance(nested, dict) and nested.get("id"):
                org_ids.append(str(nested["id"]))
            elif entry.get("id"):
                org_ids.append(str(entry["id"]))
        if len(org_ids) != 1:
            raise StepFailure(
                "org_error",
                f"expected 1 organization for smoke key, got {len(org_ids)}",
                trace_id,
            )
        self._cached_org_id = org_ids[0]
        return self._cached_org_id

    def _create_and_wait_running(self, org_id: str) -> tuple[str, float, str]:
        t0 = self._clock()
        deadline = t0 + self.create_timeout_s
        name = f"{self.name_prefix}{int(self._wall_clock() * 1000)}-{secrets.token_hex(2)}"
        payload = {
            "orgId": org_id,
            "name": name,
            "ttlSeconds": self.sandbox_ttl_s,
            "isolationTier": "ISOLATION_TIER_STANDARD",
            "projectSpec": {
                "schemaVersion": 1,
                "image": self.image,
                "workingDirectory": "/workspace",
            },
        }

        result_box: dict[str, Any] = {}
        timed_out_flag = threading.Event()

        def _do_create() -> None:
            try:
                # Allow socket slightly longer than create_timeout_s so if the
                # server returns late after our 20s step ceiling, we still learn
                # its exact environment_id and enqueue it for immediate deletion.
                resp, trace_id = self.client.call(
                    "codewire.v1.EnvironmentService/CreateEnvironment",
                    payload,
                    timeout_s=self.create_timeout_s + 15.0,
                )
                env = resp.get("environment") if isinstance(resp, dict) else None
                env_id = str(env.get("id") or "") if isinstance(env, dict) else ""
                if timed_out_flag.is_set() and env_id:
                    self._log(
                        "WARN",
                        "late CreateEnvironment completed after step timeout; queueing exact-ID delete",
                        environment_id=env_id,
                        trace_id=trace_id,
                    )
                    self.enqueue_late_cleanup(org_id, env_id)
                    return
                result_box["resp"] = resp
                result_box["trace_id"] = trace_id
            except Exception as exc:
                result_box["exc"] = exc

        worker = threading.Thread(target=_do_create, daemon=True)
        worker.start()
        worker.join(timeout=max(0.05, deadline - self._clock()))
        if worker.is_alive():
            timed_out_flag.set()
            raise StepFailure(
                "create_timeout",
                f"CreateEnvironment exceeded {self.create_timeout_s:.1f}s ceiling",
            )

        if "exc" in result_box:
            exc = result_box["exc"]
            trace = getattr(exc, "trace_id", "")
            if isinstance(exc, ConnectHttpError) and exc.status in (401, 403):
                if not self._configured_org_id:
                    self._cached_org_id = ""
            if isinstance(exc, (TimeoutError, socket.timeout)):
                raise StepFailure("create_timeout", str(exc), trace)
            raise StepFailure("create_error", f"CreateEnvironment failed: {exc}", trace)

        resp = result_box.get("resp") or {}
        last_trace = str(result_box.get("trace_id") or "")
        env = resp.get("environment") if isinstance(resp, dict) else None
        if not isinstance(env, dict) or not env.get("id"):
            raise StepFailure(
                "create_error",
                "CreateEnvironment returned no environment.id",
                last_trace,
            )

        env_id = str(env["id"])
        with self._cleanup_lock:
            self._active_env = (org_id, env_id)

        state = env.get("state")
        while state not in ("ENVIRONMENT_STATE_RUNNING", 8):
            err_reason = str(env.get("errorReason") or env.get("error_reason") or "").strip()
            if err_reason or state in TERMINAL_ERROR_STATES:
                raise StepFailure(
                    "create_error",
                    f"environment entered {state} ({err_reason or 'no errorReason'})",
                    last_trace,
                )
            rem = deadline - self._clock()
            if rem <= 0:
                raise StepFailure(
                    "create_timeout",
                    f"environment {env_id} stayed in {state} past {self.create_timeout_s:.1f}s",
                    last_trace,
                )
            time.sleep(min(self.poll_interval_s, rem))
            rem = deadline - self._clock()
            if rem <= 0:
                raise StepFailure(
                    "create_timeout",
                    f"environment {env_id} stayed in {state} past {self.create_timeout_s:.1f}s",
                    last_trace,
                )
            try:
                poll_resp, last_trace = self.client.call(
                    "codewire.v1.EnvironmentService/GetEnvironment",
                    {"orgId": org_id, "environmentId": env_id},
                    timeout_s=min(5.0, rem),
                )
            except (TimeoutError, socket.timeout) as exc:
                if self._clock() >= deadline:
                    raise StepFailure("create_timeout", str(exc), last_trace) from None
                continue
            except Exception as exc:
                trace = getattr(exc, "trace_id", last_trace)
                raise StepFailure("create_error", f"GetEnvironment failed: {exc}", trace) from None
            env = (poll_resp.get("environment") if isinstance(poll_resp, dict) else None) or {}
            state = env.get("state")

        create_s = self._clock() - t0
        self.metrics.observe_step("create", create_s)
        return env_id, create_s, last_trace

    def _run_probe(self, org_id: str, env_id: str) -> tuple[float, str]:
        t0 = self._clock()
        exec_timeout_s = max(1, int(self.probe_timeout_s) - 3)
        try:
            resp, trace_id = self.client.call(
                "codewire.v1.ExecService/Exec",
                {
                    "orgId": org_id,
                    "environmentId": env_id,
                    "command": ["/bin/sh", "-c", PROBE_COMMAND],
                    "timeout": f"{exec_timeout_s}s",
                },
                timeout_s=self.probe_timeout_s,
            )
        except (TimeoutError, socket.timeout) as exc:
            raise StepFailure("probe_timeout", f"Exec timed out: {exc}") from None
        except Exception as exc:
            trace = getattr(exc, "trace_id", "")
            raise StepFailure("probe_error", f"Exec failed: {exc}", trace) from None

        # Proto3 JSON omits int32 fields whose value is 0.
        exit_code = int(resp.get("exitCode", resp.get("exit_code", 0)) or 0)
        raw_stdout = resp.get("stdout") or ""
        try:
            stdout_text = (
                base64.b64decode(raw_stdout).decode("utf-8", errors="replace").strip()
                if isinstance(raw_stdout, str) and raw_stdout
                else ""
            )
        except Exception:
            stdout_text = str(raw_stdout).strip()

        if exit_code != 0 or not RELIABILITY_OK_RE.search(stdout_text):
            raise StepFailure(
                "probe_error",
                f"Exec verification failed (exit_code={exit_code}, stdout_len={len(stdout_text)})",
                trace_id,
            )

        probe_s = self._clock() - t0
        self.metrics.observe_step("probe", probe_s)
        return probe_s, trace_id

    def run_tick(self) -> TickResult:
        self.drain_late_cleanups(per_call_timeout_s=5.0)
        tick_t0 = self._clock()
        org_id = ""
        env_id = ""
        create_s = 0.0
        probe_s = 0.0
        destroy_s = 0.0
        inline_fallback = False
        outcome = "ok"
        trace_id = ""
        detail = ""

        try:
            org_id = self._resolve_org_id(tick_t0 + self.create_timeout_s)
            self._maybe_sweep_leaked_sandboxes(org_id)
            env_id, create_s, trace_id = self._create_and_wait_running(org_id)
            inline_fallback = create_s > 10.0
            probe_s, trace_id = self._run_probe(org_id, env_id)
        except StepFailure as fail:
            outcome = fail.outcome
            trace_id = fail.trace_id or trace_id
            detail = str(fail)[:240]
            with self._cleanup_lock:
                if not env_id and self._active_env is not None:
                    env_id = self._active_env[1]
        except Exception as exc:
            outcome = "create_error"
            detail = f"unexpected error: {exc}"[:240]
            with self._cleanup_lock:
                if not env_id and self._active_env is not None:
                    env_id = self._active_env[1]
        finally:
            with self._cleanup_lock:
                self._active_env = None
            if org_id and env_id:
                d_t0 = self._clock()
                try:
                    self._delete_exact_once(org_id, env_id, self.destroy_timeout_s)
                    destroy_s = self._clock() - d_t0
                    self.metrics.observe_step("destroy", destroy_s)
                except (TimeoutError, socket.timeout) as exc:
                    self.enqueue_late_cleanup(org_id, env_id)
                    if outcome == "ok":
                        outcome = "destroy_timeout"
                        detail = f"DeleteEnvironment timed out: {exc}"[:240]
                except Exception as exc:
                    self.enqueue_late_cleanup(org_id, env_id)
                    if outcome == "ok":
                        outcome = "destroy_error"
                        trace_id = getattr(exc, "trace_id", trace_id)
                        detail = f"DeleteEnvironment failed: {exc}"[:240]

        total_s = self._clock() - tick_t0
        if outcome == "ok":
            self.metrics.observe_step("total", total_s)

        self.metrics.record_tick(
            outcome=outcome,
            now_unix_s=self._wall_clock(),
            inline_fallback=inline_fallback,
            pending_cleanups=self.pending_cleanup_count(),
        )
        res = TickResult(
            outcome=outcome,
            environment_id=env_id,
            create_ms=round(create_s * 1000),
            probe_ms=round(probe_s * 1000),
            destroy_ms=round(destroy_s * 1000),
            total_ms=round(total_s * 1000),
            inline_fallback=inline_fallback,
            trace_id=trace_id,
            detail=detail,
        )
        self._log(
            "INFO" if outcome == "ok" else "WARN",
            "reliability canary tick",
            outcome=res.outcome,
            environment_id=res.environment_id,
            create_ms=res.create_ms,
            probe_ms=res.probe_ms,
            destroy_ms=res.destroy_ms,
            total_ms=res.total_ms,
            inline_fallback=res.inline_fallback,
            pending_cleanups=self.pending_cleanup_count(),
            trace_id=res.trace_id,
            detail=res.detail,
        )
        return res

    @staticmethod
    def _log(level: str, message: str, **fields: Any) -> None:
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "level": level,
            "msg": message,
            **{k: v for k, v in fields.items() if v != "" and v is not None},
        }
        print(json.dumps(record, separators=(",", ":")), flush=True)


def make_http_handler(metrics: CanaryMetrics) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/-/healthy", "/healthz", "/readyz"):
                body = b"ok\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/metrics" or self.path.startswith("/metrics?"):
                body = metrics.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header(
                    "Content-Type", "text/plain; version=0.0.4; charset=utf-8"
                )
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return Handler


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--api-url",
        default=os.environ.get("CODEWIRE_API_URL")
        or os.environ.get("CODEWIRE_SERVER_URL")
        or "https://codewire.sh",
    )
    p.add_argument("--api-key-file", default=os.environ.get("CODEWIRE_API_KEY_FILE"))
    p.add_argument(
        "--org-id",
        default=os.environ.get("CODEWIRE_ORGANIZATION_ID")
        or os.environ.get("CODEWIRE_ORG_ID")
        or "",
    )
    p.add_argument("--target", default=os.environ.get("CANARY_TARGET", "prod"))
    p.add_argument(
        "--image",
        default=os.environ.get("CODEWIRE_SANDBOX_IMAGE", "workspace"),
    )
    p.add_argument(
        "--interval-seconds",
        type=float,
        default=float(os.environ.get("INTERVAL_SECONDS", "60")),
    )
    p.add_argument(
        "--create-timeout-seconds",
        type=float,
        default=float(os.environ.get("CREATE_TIMEOUT_SECONDS", "20")),
    )
    p.add_argument(
        "--probe-timeout-seconds",
        type=float,
        default=float(os.environ.get("PROBE_TIMEOUT_SECONDS", "15")),
    )
    p.add_argument(
        "--destroy-timeout-seconds",
        type=float,
        default=float(os.environ.get("DESTROY_TIMEOUT_SECONDS", "15")),
    )
    p.add_argument(
        "--sandbox-ttl-seconds",
        type=int,
        default=int(os.environ.get("SANDBOX_TTL_SECONDS", "600")),
    )
    p.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", "9808")),
    )
    p.add_argument(
        "--serve",
        action="store_true",
        help="Run continuous exporter loop and serve /metrics on --port.",
    )
    p.add_argument(
        "--once",
        action="store_true",
        help="Run a single create -> probe -> destroy check and exit.",
    )
    p.add_argument(
        "--duration-seconds",
        type=float,
        default=0.0,
        help="Run periodic checks for this wall-clock duration and exit.",
    )
    p.add_argument(
        "--fail-on-error",
        action="store_true",
        help="Exit non-zero if any check fails in CLI mode.",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    metrics = CanaryMetrics(target=args.target)
    key_source = ApiKeySource(args.api_key_file)
    client = ConnectClient(args.api_url, key_source)
    canary = ReliabilityCanary(
        client,
        metrics,
        configured_org_id=args.org_id,
        image=args.image,
        create_timeout_s=args.create_timeout_seconds,
        probe_timeout_s=args.probe_timeout_seconds,
        destroy_timeout_s=args.destroy_timeout_seconds,
        sandbox_ttl_s=args.sandbox_ttl_seconds,
    )

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    server: ThreadingHTTPServer | None = None
    if args.serve:
        server = ThreadingHTTPServer(("0.0.0.0", args.port), make_http_handler(metrics))
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

    any_failed = False
    try:
        canary.sweep_leaked_sandboxes(per_call_timeout_s=10.0, reason="startup")
        if args.once:
            res = canary.run_tick()
            return 0 if res.outcome == "ok" else 1

        end_at = (
            time.monotonic() + args.duration_seconds
            if args.duration_seconds > 0
            else None
        )
        while not stop_event.is_set():
            next_tick = time.monotonic() + args.interval_seconds
            res = canary.run_tick()
            if res.outcome != "ok":
                any_failed = True
                if args.fail_on_error and not args.serve:
                    return 1
            if end_at is not None and time.monotonic() >= end_at:
                break
            wait_s = max(0.0, next_tick - time.monotonic())
            if end_at is not None:
                wait_s = min(wait_s, max(0.0, end_at - time.monotonic()))
            if stop_event.wait(timeout=wait_s):
                break
            if end_at is not None and time.monotonic() >= end_at:
                break
    finally:
        canary.drain_all_on_shutdown()
        if server is not None:
            server.shutdown()
            server.server_close()

    return 1 if (args.fail_on_error and any_failed) else 0


if __name__ == "__main__":
    sys.exit(main())
