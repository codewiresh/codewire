#!/usr/bin/env python3
"""Fail-closed Production/Dev sandbox reliability canary health check (#7979).

Queries the monitoring cluster Prometheus (either directly via --prom-url or
through the sibling infra checkout's scripts/kube-access) and refuses to pass
when:
  1. Any blocking reliability or warm-pool health alert is actively firing.
  2. The Production reliability canary has stopped reporting fresh ticks (>180s).
  3. The Production reliability canary recorded non-ok checks within --window
     (unless --allow-recent-canary-failure is explicitly passed).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

PROM_PROXY_PREFIX = (
    "/api/v1/namespaces/monitoring/services/"
    "prometheus-kube-prometheus-prometheus:9090/proxy"
)

ALWAYS_BLOCKING_ALERTS = frozenset(
    {
        "CodewireReliabilityCanaryDown",
        "CodewireReliabilityCanaryCreateSlow",
        "CodewireReliabilityCanaryStale",
        "CodewireReliabilityCanaryDevDown",
        "CodewireReliabilityCanaryDevCreateSlow",
        "CodewireReliabilityCanaryDevStale",
        "CodewireImageCacheRolloutSlow",
        "CodewireDirectWarmPoolEmpty",
        "CodewireBlankPvcPoolEmpty",
        "CodewireWarmPoolRolloutStuck",
        "CodewireWarmPoolColdFallbackHigh",
        "CodewireEdgeOriginDivergence",
        "CodewireOriginProbeDegraded",
    }
)

RECENT_FAILURE_ALERT = "CodewireReliabilityCanarySingleFailure"


class PrometheusUnavailable(RuntimeError):
    pass


def _http_get_json(url: str, timeout: float = 15.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise PrometheusUnavailable(f"HTTP request to {url} failed: {exc}") from exc
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        raise PrometheusUnavailable(f"invalid JSON from {url}: {exc}") from exc
    if not isinstance(data, dict) or data.get("status") != "success":
        raise PrometheusUnavailable(f"Prometheus API error from {url}: {data!r}")
    return data


def _resolve_monitoring_cluster(infra_dir: Path, explicit: str | None) -> str:
    if explicit:
        return explicit
    matches = sorted(
        p.parents[2].name
        for p in (infra_dir / "clusters").glob(
            "*/infrastructure/monitoring/helmrelease-prometheus.yaml"
        )
    )
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise PrometheusUnavailable(
            f"cannot discover monitoring cluster under {infra_dir}/clusters (pass --monitoring-cluster)"
        )
    raise PrometheusUnavailable(
        f"multiple monitoring clusters found ({', '.join(matches)}); pass --monitoring-cluster"
    )


def _kube_get_json(
    infra_dir: Path,
    monitoring_cluster: str | None,
    api_path: str,
    timeout: float = 30.0,
) -> dict[str, Any]:
    kube_access = infra_dir / "scripts" / "kube-access"
    if not kube_access.is_file():
        raise PrometheusUnavailable(f"kube-access not found at {kube_access}")
    cluster = _resolve_monitoring_cluster(infra_dir, monitoring_cluster)
    raw_path = f"{PROM_PROXY_PREFIX}{api_path}"
    try:
        proc = subprocess.run(
            [
                str(kube_access),
                cluster,
                "--",
                "kubectl",
                "-n",
                "monitoring",
                "get",
                "--raw",
                raw_path,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PrometheusUnavailable(f"kube-access Prometheus query failed: {exc}") from exc
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip().splitlines()
        detail = err[-1] if err else f"exit {proc.returncode}"
        raise PrometheusUnavailable(f"kube-access {cluster} failed: {detail}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise PrometheusUnavailable(f"invalid JSON from Prometheus proxy: {exc}") from exc
    if not isinstance(data, dict) or data.get("status") != "success":
        raise PrometheusUnavailable(f"Prometheus API error: {data!r}")
    return data


def _fetch(
    prom_url: str | None,
    infra_dir: Path | None,
    monitoring_cluster: str | None,
    api_path: str,
) -> dict[str, Any]:
    if prom_url:
        base = prom_url.rstrip("/")
        return _http_get_json(f"{base}{api_path}")
    if infra_dir is not None:
        return _kube_get_json(infra_dir, monitoring_cluster, api_path)
    raise PrometheusUnavailable("neither --prom-url nor --infra-dir was provided")


def _prom_query(
    prom_url: str | None,
    infra_dir: Path | None,
    monitoring_cluster: str | None,
    expr: str,
) -> list[dict[str, Any]]:
    qs = urllib.parse.urlencode({"query": expr})
    payload = _fetch(prom_url, infra_dir, monitoring_cluster, f"/api/v1/query?{qs}")
    result = payload.get("data", {}).get("result")
    if not isinstance(result, list):
        raise PrometheusUnavailable(f"malformed query result for {expr!r}")
    return result


def _parse_float(sample: dict[str, Any]) -> float:
    val = sample.get("value")
    if not isinstance(val, list) or len(val) < 2:
        raise PrometheusUnavailable(f"malformed sample value: {sample!r}")
    return float(val[1])


def check_canary_health(
    *,
    prom_url: str | None,
    infra_dir: Path | None,
    monitoring_cluster: str | None,
    window: str,
    dev_window: str | None,
    max_stale_seconds: float,
    allow_recent_failure: bool,
    allow_recent_dev_failure: bool,
) -> tuple[bool, str]:
    alerts_payload = _fetch(prom_url, infra_dir, monitoring_cluster, "/api/v1/alerts")
    alerts = alerts_payload.get("data", {}).get("alerts")
    if not isinstance(alerts, list):
        raise PrometheusUnavailable("malformed /api/v1/alerts payload")

    blocking_names = set(ALWAYS_BLOCKING_ALERTS)
    if not allow_recent_failure:
        blocking_names.add(RECENT_FAILURE_ALERT)

    firing: list[str] = []
    for alert in alerts:
        if not isinstance(alert, dict) or alert.get("state") != "firing":
            continue
        labels = alert.get("labels") or {}
        name = str(labels.get("alertname") or "")
        if name in blocking_names:
            cluster = labels.get("cluster")
            shape = labels.get("shape")
            outcome = labels.get("outcome")
            qualifiers = [
                f"{k}={v}"
                for k, v in (("cluster", cluster), ("shape", shape), ("outcome", outcome))
                if v
            ]
            suffix = f"({','.join(qualifiers)})" if qualifiers else ""
            firing.append(f"{name}{suffix}")
    if firing:
        return (
            False,
            f"blocking reliability/warm-pool alerts firing: {', '.join(sorted(firing))} (canary-alert-firing)",
        )

    staleness_expr = (
        'time() - max(codewire_reliability_canary_last_run_timestamp_seconds{target="prod"})'
    )
    staleness = _prom_query(prom_url, infra_dir, monitoring_cluster, staleness_expr)
    if not staleness:
        return (
            False,
            "Production reliability canary last_run_timestamp_seconds is missing (canary-stale)",
        )
    age_s = _parse_float(staleness[0])
    if age_s > max_stale_seconds:
        return (
            False,
            f"Production reliability canary last tick is {age_s:.0f}s old (>{max_stale_seconds:.0f}s) (canary-stale)",
        )

    failures_expr = (
        'sum by (outcome) (increase(codewire_reliability_canary_checks_total{target="prod",outcome!="ok"}'
        f"[{window}]))"
    )
    failures = _prom_query(prom_url, infra_dir, monitoring_cluster, failures_expr)
    nonzero: list[tuple[str, float]] = []
    for sample in failures:
        count = _parse_float(sample)
        if count > 0.05:
            outcome = str((sample.get("metric") or {}).get("outcome") or "unknown")
            nonzero.append((outcome, count))

    notes: list[str] = []
    if nonzero:
        breakdown = ", ".join(f"{o}={c:.1f}" for o, c in sorted(nonzero))
        if not allow_recent_failure:
            return (
                False,
                f"Production reliability canary recorded non-ok checks in last {window}: {breakdown} "
                "(canary-recent-failure; pass --allow-recent-canary-failure only when shipping the fix)",
            )
        notes.append(f"prod {window} failures bypassed: {breakdown}")

    dev_summary = ""
    if dev_window:
        dev_staleness_expr = (
            'time() - max(codewire_reliability_canary_last_run_timestamp_seconds{target="dev"})'
        )
        dev_staleness = _prom_query(prom_url, infra_dir, monitoring_cluster, dev_staleness_expr)
        if not dev_staleness:
            return (
                False,
                "Dev reliability canary last_run_timestamp_seconds is missing (canary-dev-stale)",
            )
        dev_age_s = _parse_float(dev_staleness[0])
        if dev_age_s > max_stale_seconds:
            return (
                False,
                f"Dev reliability canary last tick is {dev_age_s:.0f}s old (>{max_stale_seconds:.0f}s) (canary-dev-stale)",
            )
        dev_failures_expr = (
            'sum by (outcome) (increase(codewire_reliability_canary_checks_total{target="dev",outcome!="ok"}'
            f"[{dev_window}]))"
        )
        dev_failures = _prom_query(prom_url, infra_dir, monitoring_cluster, dev_failures_expr)
        dev_nonzero: list[tuple[str, float]] = []
        for sample in dev_failures:
            count = _parse_float(sample)
            if count > 0.05:
                outcome = str((sample.get("metric") or {}).get("outcome") or "unknown")
                dev_nonzero.append((outcome, count))
        if dev_nonzero:
            dev_breakdown = ", ".join(f"{o}={c:.1f}" for o, c in sorted(dev_nonzero))
            if not (allow_recent_dev_failure or allow_recent_failure):
                return (
                    False,
                    f"Dev reliability canary recorded non-ok checks in last {dev_window}: {dev_breakdown} "
                    "(canary-dev-recent-failure; pass --allow-recent-dev-canary-failure only when shipping the fix)",
                )
            notes.append(f"dev {dev_window} failures bypassed: {dev_breakdown}")
            dev_summary = f", Dev canary fresh ({dev_age_s:.0f}s ago)"
        else:
            dev_summary = (
                f", Dev canary fresh ({dev_age_s:.0f}s ago, 0 non-ok checks in last {dev_window})"
            )

    if notes:
        return (
            True,
            f"Production canary fresh ({age_s:.0f}s ago){dev_summary}, 0 blocking alerts firing "
            f"({'; '.join(notes)})",
        )

    return (
        True,
        f"Production canary fresh ({age_s:.0f}s ago), 0 blocking alerts firing, 0 non-ok checks in last {window}{dev_summary}",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prom-url", default="", help="Direct Prometheus base URL (e.g. http://127.0.0.1:9090)")
    parser.add_argument("--infra-dir", default="", help="Infra checkout containing scripts/kube-access")
    parser.add_argument(
        "--monitoring-cluster",
        default=os.environ.get("CODEWIRE_MONITORING_CLUSTER", ""),
        help="Optional monitoring cluster stack name (auto-discovered from --infra-dir when omitted)",
    )
    parser.add_argument("--window", default="6h", help="Lookback window for non-ok Production canary checks (default: 6h)")
    parser.add_argument(
        "--dev-window",
        default="",
        help="Optional lookback window for non-ok Dev canary checks across the Dev rollout window (e.g. 2h)",
    )
    parser.add_argument(
        "--max-stale-seconds",
        type=float,
        default=180.0,
        help="Maximum allowed age of last canary tick in seconds (default: 180)",
    )
    parser.add_argument(
        "--allow-recent-canary-failure",
        action="store_true",
        help="Allow recent non-ok Production/Dev canary checks (and SingleFailure alert) while still blocking active Down/Empty alerts",
    )
    parser.add_argument(
        "--allow-recent-dev-canary-failure",
        action="store_true",
        help="Allow recent non-ok Dev canary checks while still enforcing Production canary health",
    )
    args = parser.parse_args(argv)

    prom_url = args.prom_url.strip() or None
    infra_dir = Path(args.infra_dir) if args.infra_dir.strip() else None
    monitoring_cluster = args.monitoring_cluster.strip() or None
    dev_window = args.dev_window.strip() or None

    try:
        ok, message = check_canary_health(
            prom_url=prom_url,
            infra_dir=infra_dir,
            monitoring_cluster=monitoring_cluster,
            window=args.window,
            dev_window=dev_window,
            max_stale_seconds=args.max_stale_seconds,
            allow_recent_failure=args.allow_recent_canary_failure,
            allow_recent_dev_failure=args.allow_recent_dev_canary_failure,
        )
    except PrometheusUnavailable as exc:
        print(f"canary-health: FAIL: {exc} (canary-prometheus-unavailable)", file=sys.stderr)
        return 1

    if not ok:
        print(f"canary-health: FAIL: {message}", file=sys.stderr)
        return 1
    print(f"canary-health: OK: {message}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
