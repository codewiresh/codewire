#!/usr/bin/env python3
"""Continuous ComputeSDK-parity rollout-soak and concurrent burst gate (#8068).

Pure Python 3 stdlib (zero third-party packages) so the exact same gate runs
locally via `with-dev-smoke-auth.sh`, in pre-release readiness checks, and in
CI/Dev promotion workflows.

Sequence per iteration (exact ComputeSDK parity):
  create -> probe -> exec -> cleanup

Failure classes (exact ComputeSDK parity):
  - step_timeout: any create/probe/exec step exceeds its strict timeout
  - TypeError: network, TLS, transport, 502/503 unavailable, or malformed payload
  - probe_failed: non-zero exit code, missing output marker, terminal error state,
    or functional HTTP error during create/probe/exec
  - cleanup_failed: DeleteEnvironment fails or times out (or exact-name cleanup
    fails to remove a created scratch sandbox)

Fail-closed gate:
  Refuses to pass on ANY failure (>0), ANY uncleaned scratch sandbox, zero
  completed runs, or p99 create latency exceeding --p99-create-budget-seconds.

Safety invariants:
  - Never prints, logs, or exposes API key material.
  - Refuses HTTP redirects so Bearer tokens cannot leak.
  - Deletes ONLY sandboxes whose exact environment_id or exact scratch name was
    created by this run; sets ttlSeconds as a server-side backstop and drains
    all tracked scratch sandboxes on failure, SIGTERM, or SIGINT.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
import http.client
import json
import math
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

FAILURE_CLASSES = (
    "step_timeout",
    "TypeError",
    "probe_failed",
    "cleanup_failed",
)

PROBE_COMMAND = "printf 'PROBE_OK\\n'"
PROBE_OK_RE = re.compile(r"\bPROBE_OK\b")

EXEC_COMMAND = " && ".join(
    [
        "set -e",
        "f=/tmp/computesdk-soak-payload",
        'head -c 1048576 /dev/urandom > "$f"',
        'h() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d" " -f1; }',
        'a=$(h "$f")',
        'b=$(h "$f")',
        '[ -n "$a" ]',
        '[ "$a" = "$b" ]',
        'rm -f "$f"',
        'echo "EXEC_OK hash=$a"',
    ]
)
EXEC_OK_RE = re.compile(r"EXEC_OK hash=[0-9a-f]{64}\b")

TERMINAL_ERROR_STATES = frozenset(
    {
        "ENVIRONMENT_STATE_BUILD_FAILED",
        "ENVIRONMENT_STATE_ERROR",
        "ENVIRONMENT_STATE_DESTROYING",
        "ENVIRONMENT_STATE_DESTROYED",
    }
)

# Canonical workspace alias resolved by orchestration (`normalize_image_ref`)
# to the deployment's active `standard` workspace disk image so ComputeSDK-parity
# creates claim directly from the warm pool rather than falling back to cold OCI pull.
DEFAULT_IMAGE = "workspace"
DEFAULT_NAME_PREFIX = "cw-rollout-soak"
DEFAULT_P99_CREATE_BUDGET_S = 10.0
DEFAULT_CREATE_TIMEOUT_S = 20.0
DEFAULT_PROBE_TIMEOUT_S = 10.0
DEFAULT_EXEC_TIMEOUT_S = 15.0
DEFAULT_CLEANUP_TIMEOUT_S = 15.0
DEFAULT_SANDBOX_TTL_S = 600
LIST_MAX_PAGES = 10


class StepTimeoutError(TimeoutError):
    def __init__(self, message: str, trace_id: str = "") -> None:
        super().__init__(message)
        self.trace_id = trace_id


class MalformedResponseError(ValueError):
    def __init__(self, message: str, trace_id: str = "") -> None:
        super().__init__(message)
        self.trace_id = trace_id


class ProbeFailedError(RuntimeError):
    def __init__(self, message: str, trace_id: str = "") -> None:
        super().__init__(message)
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


def classify_failure(step: str, exc: BaseException) -> str:
    """Classify an exception at a ComputeSDK step into an exact ComputeSDK error class."""
    if step == "cleanup":
        return "cleanup_failed"

    if isinstance(exc, (StepTimeoutError, TimeoutError, socket.timeout)):
        return "step_timeout"

    if isinstance(exc, ConnectHttpError):
        code_lower = exc.code.lower()
        if exc.status in (408, 504) or code_lower == "deadline_exceeded":
            return "step_timeout"
        if exc.status in (502, 503) or code_lower == "unavailable":
            return "TypeError"
        return "probe_failed"

    if isinstance(exc, urllib.error.URLError):
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return "step_timeout"
        return "TypeError"

    if isinstance(
        exc,
        (
            ConnectionError,
            ssl.SSLError,
            http.client.HTTPException,
            OSError,
            json.JSONDecodeError,
            MalformedResponseError,
            TypeError,
        ),
    ):
        return "TypeError"

    return "probe_failed"


def _extract_trace_id(headers: Any) -> str:
    if headers is None:
        return ""
    tp = headers.get("traceparent") or ""
    parts = tp.split("-")
    if len(parts) >= 2 and len(parts[1]) == 32:
        return parts[1]
    return headers.get("x-trace-id") or ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise MalformedResponseError(f"unexpected HTTP redirect ({code}) from API")


class ApiKeySource:
    """Loads the API key from a private file (hot-reloaded) or environment."""

    def __init__(self, api_key_file: str | None) -> None:
        self._path = Path(api_key_file) if api_key_file else None
        self._cached_mtime_ns: int | None = None
        self._cached_key: str = ""
        self._lock = threading.Lock()

    def get(self) -> str:
        with self._lock:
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
            "CODEWIRE_DEV_SMOKE_API_KEY",
            "CODEWIRE_API_KEY",
        ):
            val = os.environ.get(var, "").strip()
            if val:
                return val
        raise RuntimeError(
            "missing API key: pass --api-key-file or set CODEWIRE_DEV_SMOKE_API_KEY"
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
        handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
        if self._ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._ssl_context))
        self._opener = urllib.request.build_opener(*handlers)

    def call(
        self,
        procedure: str,
        payload: dict[str, Any],
        timeout_s: float,
    ) -> tuple[dict[str, Any], str]:
        if timeout_s <= 0:
            raise StepTimeoutError(f"deadline exceeded before {procedure}")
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
                "User-Agent": "codewire-rollout-soak/1.0",
            },
        )
        try:
            with self._opener.open(req, timeout=max(0.1, timeout_s)) as resp:
                raw = resp.read()
                trace_id = _extract_trace_id(resp.headers)
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                if not isinstance(parsed, dict):
                    raise MalformedResponseError(
                        f"{procedure} returned non-object JSON", trace_id
                    )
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
                raise StepTimeoutError(f"{procedure} timed out") from None
            raise


@dataclass
class IterationResult:
    phase: str
    sandbox_name: str
    environment_id: str
    ok: bool
    failure_class: str
    failed_step: str
    cleanup_ok: bool
    create_ms: int
    probe_ms: int
    exec_ms: int
    cleanup_ms: int
    total_ms: int
    trace_id: str
    detail: str


@dataclass
class PendingCleanup:
    org_id: str
    sandbox_name: str
    environment_id: str


@dataclass
class GateEvaluation:
    ok: bool
    total_runs: int
    passed_runs: int
    failed_runs: int
    failure_counts: dict[str, int]
    cleanup_failures: int
    pending_cleanups: int
    p50_create_ms: int
    p95_create_ms: int
    p99_create_ms: int
    max_create_ms: int
    inline_fallback_count: int
    p99_create_budget_ms: int
    reasons: list[str]


def nearest_rank_percentile(values: list[int], pct: float) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    rank = max(1, math.ceil((pct / 100.0) * len(ordered)))
    return ordered[min(len(ordered) - 1, rank - 1)]


def evaluate_gate(
    results: list[IterationResult],
    *,
    p99_create_budget_s: float,
    min_runs: int = 1,
    pending_cleanups: int = 0,
    inline_fallback_threshold_ms: int = 10_000,
) -> GateEvaluation:
    """Fail-closed evaluation across all soak + burst iterations."""
    failure_counts = {fc: 0 for fc in FAILURE_CLASSES}
    passed_runs = 0
    failed_runs = 0
    cleanup_failures = 0
    create_samples: list[int] = []
    inline_fallbacks = 0

    for r in results:
        if r.ok:
            passed_runs += 1
        else:
            failed_runs += 1
            fc = r.failure_class if r.failure_class in failure_counts else "probe_failed"
            failure_counts[fc] += 1
        if not r.cleanup_ok:
            cleanup_failures += 1
        if r.create_ms > 0:
            create_samples.append(r.create_ms)
            if r.create_ms > inline_fallback_threshold_ms:
                inline_fallbacks += 1

    p50 = nearest_rank_percentile(create_samples, 50.0)
    p95 = nearest_rank_percentile(create_samples, 95.0)
    p99 = nearest_rank_percentile(create_samples, 99.0)
    mx = max(create_samples) if create_samples else 0
    budget_ms = max(1, round(p99_create_budget_s * 1000))

    reasons: list[str] = []
    if len(results) < min_runs:
        reasons.append(f"insufficient_runs({len(results)}<{min_runs})")
    if failed_runs > 0:
        breakdown = ",".join(
            f"{k}={v}" for k, v in failure_counts.items() if v > 0
        )
        reasons.append(f"failures_nonzero({failed_runs}:{breakdown})")
    if cleanup_failures > 0:
        reasons.append(f"cleanup_failures_nonzero({cleanup_failures})")
    if pending_cleanups > 0:
        reasons.append(f"uncleaned_scratch_sandboxes({pending_cleanups})")
    if create_samples and p99 > budget_ms:
        reasons.append(f"p99_create_exceeded({p99}ms>{budget_ms}ms)")

    return GateEvaluation(
        ok=len(reasons) == 0,
        total_runs=len(results),
        passed_runs=passed_runs,
        failed_runs=failed_runs,
        failure_counts=failure_counts,
        cleanup_failures=cleanup_failures,
        pending_cleanups=pending_cleanups,
        p50_create_ms=p50,
        p95_create_ms=p95,
        p99_create_ms=p99,
        max_create_ms=mx,
        inline_fallback_count=inline_fallbacks,
        p99_create_budget_ms=budget_ms,
        reasons=reasons,
    )


class RolloutSoakRunner:
    def __init__(
        self,
        client: ConnectClient,
        *,
        configured_org_id: str = "",
        image: str = DEFAULT_IMAGE,
        name_prefix: str = DEFAULT_NAME_PREFIX,
        create_timeout_s: float = DEFAULT_CREATE_TIMEOUT_S,
        probe_timeout_s: float = DEFAULT_PROBE_TIMEOUT_S,
        exec_timeout_s: float = DEFAULT_EXEC_TIMEOUT_S,
        cleanup_timeout_s: float = DEFAULT_CLEANUP_TIMEOUT_S,
        sandbox_ttl_s: int = DEFAULT_SANDBOX_TTL_S,
        poll_interval_s: float = 0.25,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        sleep_fn: Callable[[float], None] = time.sleep,
        log_fn: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.client = client
        self._configured_org_id = configured_org_id.strip()
        self._cached_org_id = self._configured_org_id
        self._org_lock = threading.Lock()
        self.image = image
        self.name_prefix = name_prefix
        self.create_timeout_s = create_timeout_s
        self.probe_timeout_s = probe_timeout_s
        self.exec_timeout_s = exec_timeout_s
        self.cleanup_timeout_s = cleanup_timeout_s
        self.sandbox_ttl_s = sandbox_ttl_s
        self.poll_interval_s = poll_interval_s
        self._clock = clock
        self._wall_clock = wall_clock
        self._sleep = sleep_fn
        self._log_fn = log_fn
        self._cleanup_lock = threading.Lock()
        self._pending_cleanups: dict[str, PendingCleanup] = {}

    def _log(self, level: str, msg: str, **fields: Any) -> None:
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self._wall_clock())),
            "level": level,
            "msg": msg,
            **{k: v for k, v in fields.items() if v != "" and v is not None},
        }
        if self._log_fn is not None:
            self._log_fn(record)
        else:
            print(json.dumps(record, separators=(",", ":")), flush=True)

    def _track_pending(self, org_id: str, sandbox_name: str, env_id: str = "") -> None:
        with self._cleanup_lock:
            existing = self._pending_cleanups.get(sandbox_name)
            resolved_id = env_id or (existing.environment_id if existing else "")
            self._pending_cleanups[sandbox_name] = PendingCleanup(
                org_id=org_id,
                sandbox_name=sandbox_name,
                environment_id=resolved_id,
            )

    def _untrack_pending(self, sandbox_name: str) -> None:
        with self._cleanup_lock:
            self._pending_cleanups.pop(sandbox_name, None)

    def pending_cleanup_count(self) -> int:
        with self._cleanup_lock:
            return len(self._pending_cleanups)

    def _resolve_org_id(self, deadline: float) -> str:
        with self._org_lock:
            if self._cached_org_id:
                return self._cached_org_id
            rem = deadline - self._clock()
            resp, trace_id = self.client.call(
                "codewire.v1.OrganizationService/ListOrganizations",
                {},
                timeout_s=min(10.0, rem),
            )
            orgs = resp.get("organizations") or []
            if not isinstance(orgs, list):
                raise MalformedResponseError(
                    "ListOrganizations returned non-list organizations", trace_id
                )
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
                raise ProbeFailedError(
                    f"expected 1 organization for smoke key, got {len(org_ids)}",
                    trace_id,
                )
            self._cached_org_id = org_ids[0]
            return self._cached_org_id

    def _find_env_id_by_exact_name(
        self, org_id: str, sandbox_name: str, timeout_s: float
    ) -> str:
        """Find a scratch sandbox by exact name (never matching other sandboxes)."""
        deadline = self._clock() + timeout_s
        page_token = ""
        for _ in range(LIST_MAX_PAGES):
            rem = deadline - self._clock()
            if rem <= 0:
                raise StepTimeoutError(
                    f"ListEnvironments timed out looking up exact sandbox {sandbox_name}"
                )
            payload: dict[str, Any] = {"orgId": org_id, "pageSize": 100}
            if page_token:
                payload["pageToken"] = page_token
            resp, _ = self.client.call(
                "codewire.v1.EnvironmentService/ListEnvironments",
                payload,
                timeout_s=min(5.0, rem),
            )
            envs = resp.get("environments") or []
            if isinstance(envs, list):
                for env in envs:
                    if isinstance(env, dict) and env.get("name") == sandbox_name:
                        eid = str(env.get("id") or "")
                        if eid:
                            return eid
            page_token = str(resp.get("nextPageToken") or resp.get("next_page_token") or "")
            if not page_token:
                break
        return ""

    def _delete_exact_id(self, org_id: str, env_id: str, timeout_s: float) -> str:
        try:
            _, trace_id = self.client.call(
                "codewire.v1.EnvironmentService/DeleteEnvironment",
                {"orgId": org_id, "environmentId": env_id},
                timeout_s=timeout_s,
            )
            return trace_id
        except ConnectHttpError as exc:
            if exc.status == 404 or exc.code == "not_found":
                return exc.trace_id
            raise

    def _cleanup_sandbox(
        self, org_id: str, sandbox_name: str, env_id: str, timeout_s: float
    ) -> tuple[bool, float, str, str]:
        """Clean up a single scratch sandbox by exact ID or exact name."""
        t0 = self._clock()
        resolved_id = env_id
        try:
            if not resolved_id:
                resolved_id = self._find_env_id_by_exact_name(
                    org_id, sandbox_name, timeout_s=min(timeout_s, 10.0)
                )
                if not resolved_id:
                    # Server never created a sandbox with this exact name.
                    self._untrack_pending(sandbox_name)
                    return True, self._clock() - t0, "", ""
            rem = max(0.5, timeout_s - (self._clock() - t0))
            trace_id = self._delete_exact_id(org_id, resolved_id, timeout_s=rem)
            self._untrack_pending(sandbox_name)
            return True, self._clock() - t0, trace_id, ""
        except Exception as exc:
            self._track_pending(org_id, sandbox_name, resolved_id)
            trace_id = getattr(exc, "trace_id", "")
            return False, self._clock() - t0, trace_id, str(exc)[:240]

    def drain_pending_cleanups(self, per_call_timeout_s: float = 10.0) -> int:
        """Retry deleting any remaining scratch sandboxes created by this run."""
        with self._cleanup_lock:
            items = list(self._pending_cleanups.values())
        for item in items:
            ok, _, _, detail = self._cleanup_sandbox(
                item.org_id,
                item.sandbox_name,
                item.environment_id,
                timeout_s=per_call_timeout_s,
            )
            if ok:
                self._log(
                    "INFO",
                    "drained scratch sandbox cleanup",
                    sandbox_name=item.sandbox_name,
                    environment_id=item.environment_id,
                )
            else:
                self._log(
                    "WARN",
                    "scratch sandbox cleanup drain failed",
                    sandbox_name=item.sandbox_name,
                    environment_id=item.environment_id,
                    detail=detail,
                )
        return self.pending_cleanup_count()

    def _create_and_wait_running(
        self, org_id: str, sandbox_name: str
    ) -> tuple[str, float, str]:
        t0 = self._clock()
        deadline = t0 + self.create_timeout_s
        payload = {
            "orgId": org_id,
            "name": sandbox_name,
            "ttlSeconds": self.sandbox_ttl_s,
            "isolationTier": "ISOLATION_TIER_STANDARD",
            "projectSpec": {
                "schemaVersion": 1,
                "image": self.image,
                "workingDirectory": "/workspace",
            },
        }
        self._track_pending(org_id, sandbox_name, "")

        result_box: dict[str, Any] = {}
        timed_out_flag = threading.Event()

        def _do_create() -> None:
            try:
                resp, trace_id = self.client.call(
                    "codewire.v1.EnvironmentService/CreateEnvironment",
                    payload,
                    timeout_s=self.create_timeout_s + 15.0,
                )
                env = resp.get("environment") if isinstance(resp, dict) else None
                env_id = str(env.get("id") or "") if isinstance(env, dict) else ""
                if timed_out_flag.is_set():
                    if env_id:
                        self._track_pending(org_id, sandbox_name, env_id)
                        try:
                            self._delete_exact_id(org_id, env_id, self.cleanup_timeout_s)
                            self._untrack_pending(sandbox_name)
                        except Exception:
                            pass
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
            raise StepTimeoutError(
                f"CreateEnvironment exceeded {self.create_timeout_s:.1f}s ceiling"
            )

        if "exc" in result_box:
            raise result_box["exc"]

        resp = result_box.get("resp")
        last_trace = str(result_box.get("trace_id") or "")
        env = resp.get("environment") if isinstance(resp, dict) else None
        if not isinstance(env, dict) or not env.get("id"):
            raise MalformedResponseError(
                "CreateEnvironment returned no environment.id", last_trace
            )

        env_id = str(env["id"])
        self._track_pending(org_id, sandbox_name, env_id)

        state = env.get("state")
        while state not in ("ENVIRONMENT_STATE_RUNNING", 8):
            err_reason = str(env.get("errorReason") or env.get("error_reason") or "").strip()
            if err_reason or state in TERMINAL_ERROR_STATES:
                raise ProbeFailedError(
                    f"environment entered {state} ({err_reason or 'no errorReason'})",
                    last_trace,
                )
            rem = deadline - self._clock()
            if rem <= 0:
                raise StepTimeoutError(
                    f"environment {env_id} stayed in {state} past {self.create_timeout_s:.1f}s",
                    last_trace,
                )
            self._sleep(min(self.poll_interval_s, rem))
            rem = deadline - self._clock()
            if rem <= 0:
                raise StepTimeoutError(
                    f"environment {env_id} stayed in {state} past {self.create_timeout_s:.1f}s",
                    last_trace,
                )
            try:
                poll_resp, last_trace = self.client.call(
                    "codewire.v1.EnvironmentService/GetEnvironment",
                    {"orgId": org_id, "environmentId": env_id},
                    timeout_s=min(5.0, rem),
                )
            except (StepTimeoutError, TimeoutError, socket.timeout) as exc:
                if self._clock() >= deadline:
                    raise StepTimeoutError(str(exc), last_trace) from None
                continue
            env = (poll_resp.get("environment") if isinstance(poll_resp, dict) else None) or {}
            state = env.get("state")

        return env_id, self._clock() - t0, last_trace

    def _run_exec_step(
        self,
        org_id: str,
        env_id: str,
        command: str,
        marker_re: re.Pattern[str],
        timeout_s: float,
        step_label: str,
    ) -> tuple[float, str]:
        t0 = self._clock()
        exec_timeout_s = max(1, int(timeout_s) - 2)
        resp, trace_id = self.client.call(
            "codewire.v1.ExecService/Exec",
            {
                "orgId": org_id,
                "environmentId": env_id,
                "command": ["/bin/sh", "-c", command],
                "timeout": f"{exec_timeout_s}s",
            },
            timeout_s=timeout_s,
        )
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
        if exit_code != 0 or not marker_re.search(stdout_text):
            raise ProbeFailedError(
                f"{step_label} verification failed (exit_code={exit_code}, stdout_len={len(stdout_text)})",
                trace_id,
            )
        return self._clock() - t0, trace_id

    def run_iteration(self, phase: str = "soak") -> IterationResult:
        t0 = self._clock()
        sandbox_name = (
            f"{self.name_prefix}-{int(self._wall_clock() * 1000)}-{secrets.token_hex(3)}"
        )
        org_id = ""
        env_id = ""
        create_s = 0.0
        probe_s = 0.0
        exec_s = 0.0
        cleanup_s = 0.0
        ok = True
        failure_class = ""
        failed_step = ""
        cleanup_ok = True
        trace_id = ""
        detail = ""

        current_step = "create"
        try:
            org_id = self._resolve_org_id(t0 + self.create_timeout_s)
            env_id, create_s, trace_id = self._create_and_wait_running(
                org_id, sandbox_name
            )
            current_step = "probe"
            probe_s, trace_id = self._run_exec_step(
                org_id,
                env_id,
                PROBE_COMMAND,
                PROBE_OK_RE,
                self.probe_timeout_s,
                "probe",
            )
            current_step = "exec"
            exec_s, trace_id = self._run_exec_step(
                org_id,
                env_id,
                EXEC_COMMAND,
                EXEC_OK_RE,
                self.exec_timeout_s,
                "exec",
            )
        except Exception as exc:
            ok = False
            failed_step = current_step
            failure_class = classify_failure(current_step, exc)
            trace_id = getattr(exc, "trace_id", "") or trace_id
            detail = str(exc)[:240]
            with self._cleanup_lock:
                pending = self._pending_cleanups.get(sandbox_name)
                if pending and pending.environment_id and not env_id:
                    env_id = pending.environment_id
        finally:
            if org_id:
                c_ok, cleanup_s, c_trace, c_detail = self._cleanup_sandbox(
                    org_id, sandbox_name, env_id, self.cleanup_timeout_s
                )
                cleanup_ok = c_ok
                if not c_ok:
                    if ok:
                        ok = False
                        failed_step = "cleanup"
                        failure_class = "cleanup_failed"
                        trace_id = c_trace or trace_id
                        detail = c_detail
                    else:
                        detail = f"{detail}; cleanup_failed: {c_detail}"[:240]

        total_s = self._clock() - t0
        result = IterationResult(
            phase=phase,
            sandbox_name=sandbox_name,
            environment_id=env_id,
            ok=ok,
            failure_class=failure_class,
            failed_step=failed_step,
            cleanup_ok=cleanup_ok,
            create_ms=round(create_s * 1000),
            probe_ms=round(probe_s * 1000),
            exec_ms=round(exec_s * 1000),
            cleanup_ms=round(cleanup_s * 1000),
            total_ms=round(total_s * 1000),
            trace_id=trace_id,
            detail=detail,
        )
        self._log(
            "INFO" if ok else "WARN",
            "computesdk soak iteration",
            phase=result.phase,
            sandbox_name=result.sandbox_name,
            environment_id=result.environment_id,
            ok=result.ok,
            failure_class=result.failure_class,
            failed_step=result.failed_step,
            cleanup_ok=result.cleanup_ok,
            create_ms=result.create_ms,
            probe_ms=result.probe_ms,
            exec_ms=result.exec_ms,
            cleanup_ms=result.cleanup_ms,
            total_ms=result.total_ms,
            trace_id=result.trace_id,
            detail=result.detail,
        )
        return result

    def run_burst(
        self, concurrency: int, rounds: int, stop_event: threading.Event | None = None
    ) -> list[IterationResult]:
        if concurrency <= 0 or rounds <= 0:
            return []
        results: list[IterationResult] = []
        for round_idx in range(1, rounds + 1):
            if stop_event is not None and stop_event.is_set():
                break
            phase = f"burst-{round_idx}"
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                futures = [
                    pool.submit(self.run_iteration, phase) for _ in range(concurrency)
                ]
                for fut in as_completed(futures):
                    results.append(fut.result())
        return results


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--api-url",
        default=os.environ.get("CODEWIRE_SERVER_URL", "https://codewire-dev.sh"),
        help="Codewire API base URL (default: https://codewire-dev.sh)",
    )
    p.add_argument(
        "--api-key-file",
        default=os.environ.get("CODEWIRE_API_KEY_FILE", ""),
        help="Private file containing the smoke API key (or use CODEWIRE_DEV_SMOKE_API_KEY)",
    )
    p.add_argument(
        "--org-id",
        default=os.environ.get("CODEWIRE_ORG_ID", ""),
        help="Optional explicit orgId (auto-discovered via ListOrganizations when omitted)",
    )
    p.add_argument(
        "--image",
        default=os.environ.get("CODEWIRE_SANDBOX_IMAGE", DEFAULT_IMAGE),
        help="Workspace image for ComputeSDK-parity creates",
    )
    p.add_argument(
        "--name-prefix",
        default=DEFAULT_NAME_PREFIX,
        help="Exact prefix for scratch sandbox names created by this run",
    )
    p.add_argument(
        "--once",
        action="store_true",
        help="Run one soak iteration (plus optional burst) and exit",
    )
    p.add_argument(
        "--duration-seconds",
        type=float,
        default=0.0,
        help="Run continuous soak loop for this many seconds (0 disables timed soak unless --until-file is set)",
    )
    p.add_argument(
        "--until-file",
        default="",
        help="Run continuous soak loop until this sentinel file exists (bounded by --max-duration-seconds)",
    )
    p.add_argument(
        "--max-duration-seconds",
        type=float,
        default=900.0,
        help="Hard upper bound on continuous soak duration in seconds (default: 900)",
    )
    p.add_argument(
        "--interval-seconds",
        type=float,
        default=10.0,
        help="Target interval between continuous soak iterations in seconds (default: 10)",
    )
    p.add_argument(
        "--burst-concurrency",
        type=int,
        default=3,
        help="Concurrent sandboxes per burst round matching ComputeSDK + canary overlap (default: 3, 0 disables)",
    )
    p.add_argument(
        "--burst-rounds",
        type=int,
        default=1,
        help="Number of concurrent burst rounds to run (default: 1)",
    )
    p.add_argument(
        "--create-timeout-seconds",
        type=float,
        default=DEFAULT_CREATE_TIMEOUT_S,
        help="Strict create + running timeout in seconds (default: 20)",
    )
    p.add_argument(
        "--probe-timeout-seconds",
        type=float,
        default=DEFAULT_PROBE_TIMEOUT_S,
        help="Strict probe Exec timeout in seconds (default: 10)",
    )
    p.add_argument(
        "--exec-timeout-seconds",
        type=float,
        default=DEFAULT_EXEC_TIMEOUT_S,
        help="Strict workload Exec timeout in seconds (default: 15)",
    )
    p.add_argument(
        "--cleanup-timeout-seconds",
        type=float,
        default=DEFAULT_CLEANUP_TIMEOUT_S,
        help="Strict DeleteEnvironment timeout in seconds (default: 15)",
    )
    p.add_argument(
        "--sandbox-ttl-seconds",
        type=int,
        default=DEFAULT_SANDBOX_TTL_S,
        help="Server-side TTL backstop for created scratch sandboxes (default: 600)",
    )
    p.add_argument(
        "--p99-create-budget-seconds",
        type=float,
        default=DEFAULT_P99_CREATE_BUDGET_S,
        help="Fail-closed p99 create latency budget in seconds (default: 10.0)",
    )
    p.add_argument(
        "--min-runs",
        type=int,
        default=1,
        help="Minimum total iterations required to pass (default: 1)",
    )
    p.add_argument(
        "--summary-json",
        default="",
        help="Optional path to write machine-readable gate summary JSON",
    )
    return p.parse_args(argv)


def _write_summary_json(path: Path, evaluation: GateEvaluation, results: list[IterationResult]) -> None:
    payload = {
        "gate": asdict(evaluation),
        "iterations": [asdict(r) for r in results],
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    key_source = ApiKeySource(args.api_key_file or None)
    client = ConnectClient(args.api_url, key_source)
    runner = RolloutSoakRunner(
        client,
        configured_org_id=args.org_id,
        image=args.image,
        name_prefix=args.name_prefix,
        create_timeout_s=args.create_timeout_seconds,
        probe_timeout_s=args.probe_timeout_seconds,
        exec_timeout_s=args.exec_timeout_seconds,
        cleanup_timeout_s=args.cleanup_timeout_seconds,
        sandbox_ttl_s=args.sandbox_ttl_seconds,
    )

    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    results: list[IterationResult] = []
    until_path = Path(args.until_file) if args.until_file else None
    try:
        if args.once:
            results.append(runner.run_iteration("soak"))
        elif args.duration_seconds > 0 or until_path is not None:
            started = time.monotonic()
            hard_end = started + max(1.0, args.max_duration_seconds)
            if args.duration_seconds > 0:
                hard_end = min(hard_end, started + args.duration_seconds)
            while not stop_event.is_set():
                if until_path is not None and until_path.exists() and len(results) >= 1:
                    break
                tick_start = time.monotonic()
                results.append(runner.run_iteration("soak"))
                if until_path is not None and until_path.exists():
                    break
                now = time.monotonic()
                if now >= hard_end:
                    break
                sleep_s = min(
                    max(0.0, (tick_start + args.interval_seconds) - now),
                    max(0.0, hard_end - now),
                )
                # Poll until-file every 0.5s while waiting so rollout completion stops promptly.
                wait_end = now + sleep_s
                while not stop_event.is_set() and time.monotonic() < wait_end:
                    if until_path is not None and until_path.exists():
                        break
                    stop_event.wait(timeout=min(0.5, max(0.0, wait_end - time.monotonic())))
                if until_path is not None and until_path.exists():
                    break

        if args.burst_concurrency > 0 and args.burst_rounds > 0 and not stop_event.is_set():
            results.extend(
                runner.run_burst(
                    args.burst_concurrency,
                    args.burst_rounds,
                    stop_event=stop_event,
                )
            )
    finally:
        pending = runner.drain_pending_cleanups(
            per_call_timeout_s=args.cleanup_timeout_seconds
        )

    evaluation = evaluate_gate(
        results,
        p99_create_budget_s=args.p99_create_budget_seconds,
        min_runs=args.min_runs,
        pending_cleanups=pending,
    )
    if args.summary_json:
        _write_summary_json(Path(args.summary_json), evaluation, results)

    status_word = "pass" if evaluation.ok else "fail"
    reasons_str = ",".join(evaluation.reasons) if evaluation.reasons else "none"
    print(
        f"[dev-acceptance] rollout-soak {status_word} "
        f"runs={evaluation.total_runs} passed={evaluation.passed_runs} "
        f"failed={evaluation.failed_runs} cleanup_failures={evaluation.cleanup_failures} "
        f"p50_create_ms={evaluation.p50_create_ms} p99_create_ms={evaluation.p99_create_ms} "
        f"budget_ms={evaluation.p99_create_budget_ms} reasons={reasons_str}",
        flush=True,
    )
    return 0 if evaluation.ok else 1


if __name__ == "__main__":
    sys.exit(main())
