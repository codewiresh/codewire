#!/usr/bin/env python3
"""Fail-closed Dev promotion gate for cw-metal-worker warm-pool readiness (#8109).

Verifies that cw-metal-worker can actually boot Metal V2 standby VMs (catching
regressions like SELinux CLONE_NEWUSER EACCES that standard Pod smoke tests do
not exercise) by checking:
  1. Dedicated Prometheus metrics on `:9461/metrics` (`--metrics-url` or
     `--metrics-file`), requiring all 5 `metal_worker_warm_pool_*` series,
     at least one successful standby boot, consecutive boot failures within
     budget (default 0), and at least `--min-standby-ready` ready standbys.
  2. Optionally `GET /v1/readyz` (`--readyz-url`), requiring HTTP 200 and
     JSON `ready == true`.

Runs with zero external dependencies and zero extra cluster RBAC.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

REQUIRED_METRICS = (
    "metal_worker_warm_pool_target_total",
    "metal_worker_warm_pool_standby_ready",
    "metal_worker_warm_pool_boot_successes_total",
    "metal_worker_warm_pool_boot_failures_total",
    "metal_worker_warm_pool_consecutive_boot_failures",
)

# Prometheus text exposition sample line:
#   metric_name[{labels}] value [timestamp]
METRIC_LINE_RE = re.compile(
    r"^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{[^}]*\})?\s+(?P<value>[^\s]+)(?:\s+[^\s]+)?$"
)


@dataclass(frozen=True)
class GateResult:
    ok: bool
    summary: str
    reason: str = ""


def parse_prometheus_metrics(text: str) -> dict[str, float]:
    """Parse Prometheus text exposition lines into summed metric values."""
    totals: dict[str, float] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = METRIC_LINE_RE.match(line)
        if not match:
            continue
        name = match.group("name")
        if name not in REQUIRED_METRICS:
            continue
        try:
            value = float(match.group("value"))
        except ValueError as exc:
            raise ValueError(f"invalid numeric value for {name}: {match.group('value')!r}") from exc
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"non-finite or negative value for {name}: {value}")
        totals[name] = totals.get(name, 0.0) + value
    return totals


def evaluate_metrics(
    metrics: dict[str, float],
    *,
    min_standby_ready: int = 1,
    max_consecutive_failures: int = 0,
    allow_disabled: bool = False,
) -> GateResult:
    """Fail-closed evaluation of cw-metal-worker warm-pool metrics."""
    missing = [name for name in REQUIRED_METRICS if name not in metrics]
    if missing:
        return GateResult(
            ok=False,
            reason=f"missing_metrics={','.join(missing)}",
            summary=f"missing required warm-pool metrics: {', '.join(missing)}",
        )

    target_total = int(metrics["metal_worker_warm_pool_target_total"])
    standby_ready = int(metrics["metal_worker_warm_pool_standby_ready"])
    boot_successes = int(metrics["metal_worker_warm_pool_boot_successes_total"])
    boot_failures = int(metrics["metal_worker_warm_pool_boot_failures_total"])
    consecutive_failures = int(metrics["metal_worker_warm_pool_consecutive_boot_failures"])

    details = (
        f"target={target_total} standby_ready={standby_ready} "
        f"boot_successes={boot_successes} boot_failures={boot_failures} "
        f"consecutive_failures={consecutive_failures}"
    )

    if target_total == 0:
        if allow_disabled:
            return GateResult(ok=True, summary=f"warm_pool_disabled {details}")
        return GateResult(
            ok=False,
            reason="warm_pool_disabled",
            summary=f"warm pool target_total is 0 (pass --allow-disabled to permit): {details}",
        )

    if boot_successes < 1:
        return GateResult(
            ok=False,
            reason="no_successful_standby_boot",
            summary=f"zero warm-pool standby VMs have booted cleanly: {details}",
        )

    if consecutive_failures > max_consecutive_failures:
        return GateResult(
            ok=False,
            reason="consecutive_boot_failures",
            summary=(
                f"consecutive warm-pool boot failures ({consecutive_failures}) "
                f"exceed limit ({max_consecutive_failures}): {details}"
            ),
        )

    if standby_ready < min_standby_ready:
        return GateResult(
            ok=False,
            reason="insufficient_standby_ready",
            summary=(
                f"warm-pool standby_ready ({standby_ready}) "
                f"below minimum ({min_standby_ready}): {details}"
            ),
        )

    return GateResult(ok=True, summary=details)


def _build_ssl_context(ca_cert: str | None) -> ssl.SSLContext | None:
    if not ca_cert:
        return None
    return ssl.create_default_context(cafile=ca_cert)


def fetch_url(url: str, *, timeout_seconds: float, ca_cert: str | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    context = _build_ssl_context(ca_cert)
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds, context=context) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, body
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, body


def check_readyz_url(url: str, *, timeout_seconds: float, ca_cert: str | None = None) -> GateResult:
    try:
        status, body = fetch_url(url, timeout_seconds=timeout_seconds, ca_cert=ca_cert)
    except Exception as exc:  # noqa: BLE001
        return GateResult(ok=False, reason="readyz_unreachable", summary=f"readyz request failed: {exc}")

    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        return GateResult(
            ok=False,
            reason="readyz_invalid_json",
            summary=f"readyz HTTP {status} returned non-JSON body: {exc}",
        )

    if not isinstance(payload, dict):
        return GateResult(
            ok=False,
            reason="readyz_invalid_payload",
            summary=f"readyz HTTP {status} returned non-object JSON",
        )

    ready = payload.get("ready")
    reason = payload.get("reason", "unknown")
    if status != 200 or ready is not True:
        return GateResult(
            ok=False,
            reason=f"readyz_unready({reason})",
            summary=(
                f"readyz HTTP {status} ready={ready!r} reason={reason!r} "
                f"target={payload.get('target_total')} standby_ready={payload.get('standby_ready')} "
                f"consecutive_failures={payload.get('consecutive_boot_failures')}"
            ),
        )

    return GateResult(
        ok=True,
        summary=(
            f"readyz=ok reason={reason} target={payload.get('target_total')} "
            f"standby_ready={payload.get('standby_ready')} "
            f"consecutive_failures={payload.get('consecutive_boot_failures')}"
        ),
    )


def run_once(args: argparse.Namespace) -> GateResult:
    summaries: list[str] = []

    if args.readyz_url:
        readyz_res = check_readyz_url(
            args.readyz_url,
            timeout_seconds=args.http_timeout_seconds,
            ca_cert=args.ca_cert,
        )
        if not readyz_res.ok:
            return readyz_res
        summaries.append(readyz_res.summary)

    if args.metrics_file or args.metrics_url:
        try:
            if args.metrics_file:
                text = Path(args.metrics_file).read_text(encoding="utf-8")
            else:
                status, text = fetch_url(
                    args.metrics_url,
                    timeout_seconds=args.http_timeout_seconds,
                    ca_cert=args.ca_cert,
                )
                if status != 200:
                    return GateResult(
                        ok=False,
                        reason=f"metrics_http_{status}",
                        summary=f"metrics endpoint returned HTTP {status}",
                    )
            parsed = parse_prometheus_metrics(text)
        except Exception as exc:  # noqa: BLE001
            return GateResult(
                ok=False,
                reason="metrics_read_error",
                summary=f"failed to read/parse warm-pool metrics: {exc}",
            )

        metrics_res = evaluate_metrics(
            parsed,
            min_standby_ready=args.min_standby_ready,
            max_consecutive_failures=args.max_consecutive_failures,
            allow_disabled=args.allow_disabled,
        )
        if not metrics_res.ok:
            return metrics_res
        summaries.append(metrics_res.summary)

    return GateResult(ok=True, summary=" ".join(summaries))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fail-closed Dev promotion gate for cw-metal-worker warm-pool readiness."
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--metrics-url",
        default="",
        help="HTTP(S) URL for cw-metal-worker /metrics (e.g. http://<worker>:9461/metrics)",
    )
    source.add_argument(
        "--metrics-file",
        default="",
        help="Path to a captured Prometheus /metrics text file (offline / unit tests)",
    )
    parser.add_argument(
        "--readyz-url",
        default="",
        help="Optional HTTP(S) URL for cw-metal-worker /v1/readyz",
    )
    parser.add_argument(
        "--ca-cert",
        default="",
        help="Optional CA certificate path for HTTPS endpoints",
    )
    parser.add_argument(
        "--min-standby-ready",
        type=int,
        default=1,
        help="Minimum required ready warm-pool standby VMs when enabled (default: 1)",
    )
    parser.add_argument(
        "--max-consecutive-failures",
        type=int,
        default=0,
        help="Maximum allowed consecutive warm-pool boot failures (default: 0)",
    )
    parser.add_argument(
        "--allow-disabled",
        action="store_true",
        help="Pass when metal_worker_warm_pool_target_total == 0",
    )
    parser.add_argument(
        "--http-timeout-seconds",
        type=float,
        default=5.0,
        help="Per-request HTTP timeout in seconds (default: 5.0)",
    )
    parser.add_argument(
        "--wait-seconds",
        type=float,
        default=0.0,
        help="Total seconds to poll until ready before failing closed (default: 0)",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Seconds between polls when --wait-seconds > 0 (default: 2.0)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.metrics_url and not args.metrics_file and not args.readyz_url:
        parser.error("at least one of --metrics-url, --metrics-file, or --readyz-url is required")
    if args.min_standby_ready < 0:
        parser.error("--min-standby-ready must be >= 0")
    if args.max_consecutive_failures < 0:
        parser.error("--max-consecutive-failures must be >= 0")
    if args.http_timeout_seconds <= 0:
        parser.error("--http-timeout-seconds must be > 0")
    if args.wait_seconds < 0:
        parser.error("--wait-seconds must be >= 0")
    if args.poll_interval <= 0:
        parser.error("--poll-interval must be > 0")

    args.ca_cert = args.ca_cert or None

    deadline = time.monotonic() + args.wait_seconds
    last_result = run_once(args)
    while not last_result.ok and time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(args.poll_interval, remaining))
        last_result = run_once(args)

    if last_result.ok:
        print(f"[metal-worker-gate] PASS {last_result.summary}")
        return 0

    print(
        f"[metal-worker-gate] FAIL reason={last_result.reason} {last_result.summary}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
