#!/usr/bin/env python3
"""Fail-closed verifier for Dev 19-suite benchmark sweep receipts.

Verifies that a candidate release SHA has a recorded passing Dev benchmark
sweep receipt covering all required suites before cutting a Production release.

Receipt JSON schema (schema_version = 1):
{
  "schema_version": 1,
  "target": "dev",
  "source_sha": "<40-char lowercase hex commit SHA>",
  "status": "pass",
  "suites_total": 19,
  "suites_passed": 19,
  "suites_failed": 0,
  "suites_skipped": 0,
  "recorded_at": "2026-12-28T10:00:00Z",
  "suites": [
    {"name": "<suite-name>", "status": "pass"}
  ]
}

The optional "suites" list, when present, must contain exactly "suites_total"
entries and every entry must have a non-empty name and status == "pass".
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
RFC3339_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})$"
)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_rfc3339_epoch(raw: object) -> float | None:
    if not isinstance(raw, str) or not RFC3339_RE.match(raw):
        return None
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc).timestamp()


def fail(message: str, code: str) -> int:
    print(f"dev-sweep-receipt: FAIL: {message} ({code})", file=sys.stderr)
    return 1


def verify_receipt(
    receipt_path: Path,
    expected_commit: str,
    *,
    min_suites: int = 19,
    commit_timestamp: int | None = None,
) -> tuple[bool, str, str]:
    if not HEX40_RE.match(expected_commit):
        return False, f"expected commit '{expected_commit}' is not a 40-char hex SHA", "dev-sweep-receipt-invalid"
    if min_suites < 1:
        return False, "min_suites must be >= 1", "dev-sweep-receipt-invalid"
    if not receipt_path.is_file():
        return False, f"Dev benchmark sweep receipt not found at {receipt_path}", "dev-sweep-receipt-missing"

    try:
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"invalid Dev benchmark sweep receipt JSON: {exc}", "dev-sweep-receipt-invalid"

    if not isinstance(data, dict):
        return False, "Dev benchmark sweep receipt must be a JSON object", "dev-sweep-receipt-invalid"

    if data.get("schema_version") != 1 or isinstance(data.get("schema_version"), bool):
        return False, "Dev benchmark sweep receipt schema_version must be 1", "dev-sweep-receipt-invalid"

    target = data.get("target")
    if target != "dev":
        return False, f"Dev benchmark sweep receipt target is {target!r}, want 'dev'", "dev-sweep-receipt-wrong-target"

    source_sha = data.get("source_sha")
    if not isinstance(source_sha, str) or not HEX40_RE.match(source_sha):
        return False, "Dev benchmark sweep receipt source_sha must be a 40-char lowercase hex SHA", "dev-sweep-receipt-invalid"
    if source_sha != expected_commit:
        return (
            False,
            f"Dev benchmark sweep receipt source_sha {source_sha[:12]} does not match candidate {expected_commit[:12]}",
            "dev-sweep-receipt-sha-mismatch",
        )

    recorded_epoch = _parse_rfc3339_epoch(data.get("recorded_at"))
    if recorded_epoch is None:
        return False, "Dev benchmark sweep receipt recorded_at must be a valid RFC 3339 timestamp", "dev-sweep-receipt-invalid"
    if commit_timestamp is not None and recorded_epoch < float(commit_timestamp):
        return (
            False,
            f"Dev benchmark sweep receipt recorded_at ({data.get('recorded_at')}) predates candidate commit {expected_commit[:12]}",
            "dev-sweep-receipt-before-source",
        )

    suites_total = data.get("suites_total")
    suites_passed = data.get("suites_passed")
    suites_failed = data.get("suites_failed")
    suites_skipped = data.get("suites_skipped")
    if not all(_is_int(v) for v in (suites_total, suites_passed, suites_failed, suites_skipped)):
        return False, "Dev benchmark sweep receipt suite counts must be integers", "dev-sweep-receipt-invalid"

    if suites_total < min_suites:
        return (
            False,
            f"Dev benchmark sweep receipt ran {suites_total} suites, require at least {min_suites}",
            "dev-sweep-receipt-incomplete",
        )

    status = data.get("status")
    if status != "pass" or suites_failed != 0 or suites_skipped != 0 or suites_passed != suites_total:
        return (
            False,
            f"Dev benchmark sweep receipt did not pass cleanly (status={status!r}, passed={suites_passed}/{suites_total}, failed={suites_failed}, skipped={suites_skipped})",
            "dev-sweep-receipt-failed",
        )

    suites = data.get("suites")
    if suites is not None:
        if not isinstance(suites, list) or len(suites) != suites_total:
            return (
                False,
                "Dev benchmark sweep receipt suites array length does not match suites_total",
                "dev-sweep-receipt-invalid",
            )
        seen_names: set[str] = set()
        for entry in suites:
            if not isinstance(entry, dict):
                return False, "Dev benchmark sweep receipt contains non-object suite entry", "dev-sweep-receipt-invalid"
            name = entry.get("name")
            entry_status = entry.get("status")
            if not isinstance(name, str) or not name.strip():
                return False, "Dev benchmark sweep receipt suite entry missing name", "dev-sweep-receipt-invalid"
            if name in seen_names:
                return False, f"Dev benchmark sweep receipt duplicates suite {name!r}", "dev-sweep-receipt-invalid"
            seen_names.add(name)
            if entry_status != "pass":
                return (
                    False,
                    f"Dev benchmark sweep receipt suite {name!r} has status {entry_status!r}, want 'pass'",
                    "dev-sweep-receipt-failed",
                )

    return (
        True,
        f"Dev benchmark sweep receipt verified for {expected_commit[:12]} ({suites_passed}/{suites_total} suites passed)",
        "ok",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a Dev 19-suite benchmark sweep receipt for an exact candidate SHA."
    )
    parser.add_argument("--commit", required=True, help="Expected 40-char lowercase hex candidate SHA")
    parser.add_argument("--receipt", required=True, help="Path to Dev benchmark sweep receipt JSON")
    parser.add_argument("--min-suites", type=int, default=19, help="Minimum required passing suites (default: 19)")
    parser.add_argument(
        "--commit-timestamp",
        type=int,
        default=None,
        help="Optional candidate committer Unix timestamp; receipt recorded_at must be >= this",
    )
    args = parser.parse_args(argv)

    ok, msg, code = verify_receipt(
        Path(args.receipt),
        args.commit,
        min_suites=args.min_suites,
        commit_timestamp=args.commit_timestamp,
    )
    if not ok:
        return fail(msg, code)
    print(f"dev-sweep-receipt: OK: {msg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
