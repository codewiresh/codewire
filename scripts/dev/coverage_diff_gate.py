#!/usr/bin/env python3
"""Pure-production coverage filtering, PR diff-coverage gate, and monotonic ratchet.

Provides:
  - Rust source analysis to separate inline `#[cfg(test)]` blocks from production
    lines and to audit justified `// coverage:ignore - <reason>` annotations.
  - Pure-production LCOV aggregation per crate and SDK component.
  - Changed-crate/component discovery from `git diff` for fast scoped PR runs.
  - >=90% PR diff-coverage enforcement on added/modified executable production lines.
  - Monotonic per-crate/component ratchet checking and auto-ratcheting against
    `.config/coverage-ratchet.json`.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


RATCHET_SCHEMA = "codewire.coverage-ratchet/v1"

EXCLUDED_PATH_RE = re.compile(
    r"(^|/)(target|\.tmp|\.cargo|rustc)/"
    r"|(^|/)crates/codewire-workspace-hack/"
    r"|(^|/)crates/(codewire-proto|codewire-admin-proto)/"
    r"|(^|/)crates/[^/]+/(tests|benches|examples)/"
    r"|(^|/)crates/[^/]+/src/(.*/)?(tests|database_tests)/"
    r"|(^|/)crates/[^/]+/src/(.*/)?(tests|[^/]+_tests|test_support|test_helpers|testing)\.rs$"
    r"|(^|/)crates/[^/]+/src/bin/[^/]*smoke[^/]*(\.rs|/)"
    r"|(^|/)build\.rs$"
    r"|(^|/)libs/(gen-go|gen-python)/"
    r"|(^|/)packages/codewire-proto-ts/"
    r"|(^|/)libs/sdk-go/.*_test\.go$"
    r"|(^|/)libs/sdk-ts/src/(test|e2e|.*\.test)\.ts$"
    r"|(^|/)libs/sdk-python/test_.*\.py$"
)

HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")
DIFF_PLUS_FILE_RE = re.compile(r"^\+\+\+ b/(?P<path>.+)$")

IGNORE_LINE_RE = re.compile(r"//\s*coverage:ignore(?:\s*-\s*(?P<reason>.*))?$")
IGNORE_START_RE = re.compile(r"//\s*coverage:ignore-start(?:\s*-\s*(?P<reason>.*))?$")
IGNORE_END_RE = re.compile(r"//\s*coverage:ignore-end\b")
CFG_TEST_ATTR_RE = re.compile(r"^\s*#\[cfg\(\s*test\s*\)\]\s*$")


def pct(covered: int, total: int) -> float:
    if total <= 0:
        return 100.0
    return round((covered / total) * 100.0, 2)


def floor_to_step(value: float, step: float) -> float:
    if step <= 0:
        return round(value, 2)
    return round(math.floor((value + 1e-9) / step) * step, 2)


def is_excluded_rel_path(rel_path: str) -> bool:
    normalized = rel_path.replace("\\", "/").lstrip("./")
    return EXCLUDED_PATH_RE.search(normalized) is not None


def _strip_rust_strings_and_comments(line: str, in_block_comment: bool) -> tuple[str, bool]:
    """Return code-only characters from a Rust line for accurate brace counting."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if in_block_comment:
            end = line.find("*/", i)
            if end == -1:
                return "".join(out), True
            i = end + 2
            in_block_comment = False
            continue
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        # Raw string literal: r#"..."# or br#"..."#
        if ch == "r" or (ch == "b" and nxt == "r"):
            start = i + (2 if ch == "b" else 1)
            j = start
            while j < n and line[j] == "#":
                j += 1
            if j < n and line[j] == '"':
                hashes = j - start
                close_seq = '"' + ("#" * hashes)
                end = line.find(close_seq, j + 1)
                if end == -1:
                    break
                i = end + len(close_seq)
                continue
        if ch == '"':
            i += 1
            while i < n:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        # Character literal (avoid lifetimes like `'a` or `'static`)
        if ch == "'" and i + 2 < n:
            if line[i + 1] == "\\" and i + 3 < n:
                end = line.find("'", i + 2)
                if end != -1 and end - i <= 8:
                    i = end + 1
                    continue
            elif line[i + 2] == "'":
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment


def analyze_rust_source(source_text: str) -> dict[str, Any]:
    """Identify inline `#[cfg(test)]` line numbers and `// coverage:ignore` markers.

    Tracks brace depth across multi-line items annotated with `#[cfg(test)]`
    (modules, helper functions, structs, impls) so production code appearing
    later in the same file is never accidentally discarded.
    """
    lines = source_text.splitlines()
    test_lines: set[int] = set()
    ignored_lines: set[int] = set()
    ignore_errors: list[dict[str, Any]] = []

    in_block_comment = False
    pending_cfg_test = False
    cfg_test_active = False
    cfg_test_brace_depth = 0
    cfg_test_saw_open_brace = False
    in_ignore_block = False
    ignore_block_start_line = 0

    for lineno, raw_line in enumerate(lines, 1):
        stripped = raw_line.strip()

        # Check coverage:ignore annotations first (only meaningful on prod lines).
        if not cfg_test_active:
            m_start = IGNORE_START_RE.search(raw_line)
            if m_start:
                reason = (m_start.group("reason") or "").strip()
                if not reason:
                    ignore_errors.append(
                        {"line": lineno, "error": "coverage:ignore-start requires '- <reason>'"}
                    )
                in_ignore_block = True
                ignore_block_start_line = lineno
                ignored_lines.add(lineno)
            elif IGNORE_END_RE.search(raw_line):
                ignored_lines.add(lineno)
                in_ignore_block = False
            else:
                if in_ignore_block:
                    ignored_lines.add(lineno)
                else:
                    m_line = IGNORE_LINE_RE.search(raw_line)
                    if m_line:
                        reason = (m_line.group("reason") or "").strip()
                        if not reason:
                            ignore_errors.append(
                                {"line": lineno, "error": "coverage:ignore requires '- <reason>'"}
                            )
                        ignored_lines.add(lineno)

        code_part, in_block_comment = _strip_rust_strings_and_comments(raw_line, in_block_comment)

        if not cfg_test_active and CFG_TEST_ATTR_RE.match(stripped):
            pending_cfg_test = True
            test_lines.add(lineno)
            continue

        if pending_cfg_test:
            test_lines.add(lineno)
            # Keep consuming stacked attributes like #[allow(...)] or #[path = ...]
            if not stripped or stripped.startswith("#[") or stripped.startswith("//"):
                continue
            pending_cfg_test = False
            cfg_test_active = True
            cfg_test_brace_depth = 0
            cfg_test_saw_open_brace = False

        if cfg_test_active:
            test_lines.add(lineno)
            opens = code_part.count("{")
            closes = code_part.count("}")
            if opens > 0:
                cfg_test_saw_open_brace = True
            cfg_test_brace_depth += opens - closes
            if cfg_test_saw_open_brace and cfg_test_brace_depth <= 0:
                cfg_test_active = False
            elif not cfg_test_saw_open_brace and ";" in code_part:
                # Single-statement item like `#[cfg(test)] mod tests;` or `use ...;`
                cfg_test_active = False

    if in_ignore_block:
        ignore_errors.append(
            {
                "line": ignore_block_start_line,
                "error": "unterminated coverage:ignore-start without matching coverage:ignore-end",
            }
        )

    return {
        "test_lines": test_lines,
        "ignored_lines": ignored_lines - test_lines,
        "ignore_errors": ignore_errors,
    }


def component_for_rel_path(rel_path: str) -> tuple[str, str] | None:
    """Return (kind, name) for a repo-relative measured source file."""
    normalized = rel_path.replace("\\", "/").lstrip("./")
    parts = normalized.split("/")
    if len(parts) >= 2 and parts[0] == "crates":
        return ("crate", parts[1])
    if len(parts) >= 2 and parts[0] == "libs" and parts[1] in ("sdk-go", "sdk-ts", "sdk-python"):
        return ("sdk", parts[1])
    return None


def parse_lcov(lcov_path: Path, repo_root: Path) -> dict[str, dict[int, int]]:
    """Parse LCOV file into `{repo_relative_path: {line_no: max_hits}}`."""
    resolved_root = repo_root.resolve()
    files: dict[str, dict[int, int]] = {}
    current_rel: str | None = None

    for raw in lcov_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if raw.startswith("SF:"):
            sf = raw[3:].strip()
            sf_path = Path(sf)
            if sf_path.is_absolute():
                try:
                    current_rel = str(sf_path.resolve().relative_to(resolved_root))
                except ValueError:
                    # Fallback when LCOV contains paths from another checkout root
                    norm = sf.replace("\\", "/")
                    marker_match = re.search(r"/(crates|libs|packages|apps)/.+", norm)
                    current_rel = marker_match.group(0).lstrip("/") if marker_match else None
            else:
                current_rel = sf.replace("\\", "/").lstrip("./")
            if current_rel:
                files.setdefault(current_rel, {})
        elif current_rel and raw.startswith("DA:"):
            parts = raw[3:].split(",")
            if len(parts) >= 2:
                ln = int(parts[0])
                hits = int(parts[1])
                bucket = files[current_rel]
                if ln not in bucket or hits > bucket[ln]:
                    bucket[ln] = hits
        elif raw == "end_of_record":
            current_rel = None

    return files


def compute_pure_prod_from_lcov(lcov_path: Path, repo_root: Path) -> dict[str, Any]:
    """Compute pure-production line metrics per component/crate from LCOV."""
    lcov_files = parse_lcov(lcov_path, repo_root)
    per_component: dict[str, dict[str, int]] = {}
    ignore_errors: list[dict[str, Any]] = []
    inline_test_total = 0
    inline_test_covered = 0

    for rel, hits in sorted(lcov_files.items()):
        if is_excluded_rel_path(rel):
            continue
        comp = component_for_rel_path(rel)
        if comp is None:
            continue
        _kind, comp_name = comp

        test_lines: set[int] = set()
        ignored_lines: set[int] = set()
        abs_path = repo_root / rel
        if rel.endswith(".rs") and abs_path.is_file():
            analysis = analyze_rust_source(abs_path.read_text(encoding="utf-8", errors="ignore"))
            test_lines = analysis["test_lines"]
            ignored_lines = analysis["ignored_lines"]
            for err in analysis["ignore_errors"]:
                ignore_errors.append({"file": rel, **err})

        bucket = per_component.setdefault(
            comp_name,
            {
                "files": 0,
                "raw_covered": 0,
                "raw_total": 0,
                "prod_covered": 0,
                "prod_total": 0,
                "ignored_lines": 0,
            },
        )
        bucket["files"] += 1

        for ln, count in hits.items():
            bucket["raw_total"] += 1
            if count > 0:
                bucket["raw_covered"] += 1
            if ln in test_lines:
                inline_test_total += 1
                if count > 0:
                    inline_test_covered += 1
                continue
            if ln in ignored_lines:
                bucket["ignored_lines"] += 1
                continue
            bucket["prod_total"] += 1
            if count > 0:
                bucket["prod_covered"] += 1

    components_out: dict[str, dict[str, Any]] = {}
    tot_prod_c = 0
    tot_prod_t = 0
    tot_raw_c = 0
    tot_raw_t = 0
    for name in sorted(per_component):
        b = per_component[name]
        tot_prod_c += b["prod_covered"]
        tot_prod_t += b["prod_total"]
        tot_raw_c += b["raw_covered"]
        tot_raw_t += b["raw_total"]
        raw_p = pct(b["raw_covered"], b["raw_total"]) if b["raw_total"] else 0.0
        prod_p = pct(b["prod_covered"], b["prod_total"]) if b["prod_total"] else 0.0
        components_out[name] = {
            **b,
            "raw_line_percent": raw_p,
            "pure_prod_line_percent": prod_p,
            "inflation_pp": round(raw_p - prod_p, 2),
        }

    return {
        "components": components_out,
        "totals": {
            "raw_covered": tot_raw_c,
            "raw_total": tot_raw_t,
            "raw_line_percent": pct(tot_raw_c, tot_raw_t) if tot_raw_t else 0.0,
            "prod_covered": tot_prod_c,
            "prod_total": tot_prod_t,
            "pure_prod_line_percent": pct(tot_prod_c, tot_prod_t) if tot_prod_t else 0.0,
            "inline_test_covered": inline_test_covered,
            "inline_test_total": inline_test_total,
            "inflation_pp": round(
                (pct(tot_raw_c, tot_raw_t) if tot_raw_t else 0.0)
                - (pct(tot_prod_c, tot_prod_t) if tot_prod_t else 0.0),
                2,
            ),
        },
        "ignore_errors": ignore_errors,
    }


def parse_unified_diff_added_lines(diff_text: str) -> dict[str, set[int]]:
    """Parse `git diff -U0` output into `{repo_relative_path: {added_line_numbers}}`."""
    added: dict[str, set[int]] = {}
    current_file: str | None = None

    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            m_file = DIFF_PLUS_FILE_RE.match(line)
            current_file = m_file.group("path") if m_file else None
            continue
        if current_file is None:
            continue
        m_hunk = HUNK_HEADER_RE.match(line)
        if m_hunk:
            start = int(m_hunk.group("start"))
            count = int(m_hunk.group("count")) if m_hunk.group("count") is not None else 1
            if count > 0:
                bucket = added.setdefault(current_file, set())
                for ln in range(start, start + count):
                    bucket.add(ln)

    return added


def git_diff_unified(repo_root: Path, base_ref: str, head_ref: str = "HEAD") -> str:
    res = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "diff",
            "-U0",
            "--no-color",
            "--no-renames",
            "--diff-filter=AM",
            f"{base_ref}...{head_ref}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout


def git_changed_paths(repo_root: Path, base_ref: str, head_ref: str = "HEAD") -> list[str]:
    res = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "diff",
            "--name-only",
            "--diff-filter=AM",
            f"{base_ref}...{head_ref}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def changed_components_from_paths(
    changed_paths: list[str],
    excluded_crates: set[str] | None = None,
) -> dict[str, Any]:
    """Map changed repo-relative paths to affected Rust crates and SDKs."""
    excluded = set(excluded_crates or ()) | {
        "codewire-workspace-hack",
        "codewire-proto",
        "codewire-admin-proto",
    }
    rust_crates: set[str] = set()
    sdks: set[str] = set()

    for rel in changed_paths:
        norm = rel.replace("\\", "/").lstrip("./")
        parts = norm.split("/")
        if len(parts) >= 3 and parts[0] == "crates" and norm.endswith(".rs"):
            crate = parts[1]
            if crate not in excluded and not is_excluded_rel_path(norm):
                rust_crates.add(crate)
        elif len(parts) >= 3 and parts[0] == "libs" and parts[1] in ("sdk-go", "sdk-ts", "sdk-python"):
            if not is_excluded_rel_path(norm):
                sdks.add(parts[1])

    return {
        "rust_crates": sorted(rust_crates),
        "sdks": sorted(sdks),
    }


def evaluate_diff_coverage(
    repo_root: Path,
    lcov_path: Path,
    added_by_file: dict[str, set[int]],
    min_percent: float = 90.0,
    max_ignore_percent: float = 1.0,
) -> dict[str, Any]:
    """Evaluate PR diff coverage against LCOV on added/modified production lines."""
    lcov_files = parse_lcov(lcov_path, repo_root)

    diff_total = 0
    diff_covered = 0
    ignored_diff_lines = 0
    uncovered: list[dict[str, Any]] = []
    file_summaries: list[dict[str, Any]] = []
    ignore_errors: list[dict[str, Any]] = []

    for rel in sorted(added_by_file):
        if is_excluded_rel_path(rel):
            continue
        if component_for_rel_path(rel) is None:
            continue
        line_hits = lcov_files.get(rel)
        if not line_hits:
            continue

        test_lines: set[int] = set()
        ignored_lines: set[int] = set()
        abs_path = repo_root / rel
        if rel.endswith(".rs") and abs_path.is_file():
            analysis = analyze_rust_source(abs_path.read_text(encoding="utf-8", errors="ignore"))
            test_lines = analysis["test_lines"]
            ignored_lines = analysis["ignored_lines"]
            for err in analysis["ignore_errors"]:
                if err["line"] in added_by_file[rel]:
                    ignore_errors.append({"file": rel, **err})

        f_total = 0
        f_covered = 0
        f_uncovered: list[int] = []
        for ln in sorted(added_by_file[rel]):
            if ln not in line_hits:
                continue
            if ln in test_lines:
                continue
            if ln in ignored_lines:
                ignored_diff_lines += 1
                continue
            f_total += 1
            if line_hits[ln] > 0:
                f_covered += 1
            else:
                f_uncovered.append(ln)
                uncovered.append({"file": rel, "line": ln})

        if f_total > 0:
            diff_total += f_total
            diff_covered += f_covered
            file_summaries.append(
                {
                    "file": rel,
                    "covered": f_covered,
                    "total": f_total,
                    "percent": pct(f_covered, f_total),
                    "uncovered_lines": f_uncovered,
                }
            )

    eligible_total = diff_total + ignored_diff_lines
    ignore_pct = round((ignored_diff_lines / eligible_total) * 100.0, 2) if eligible_total > 0 else 0.0
    ignore_cap_exceeded = eligible_total > 0 and ignore_pct > max_ignore_percent

    if diff_total == 0:
        return {
            "passed": not ignore_errors and not ignore_cap_exceeded,
            "skipped": True,
            "diff_covered": 0,
            "diff_total": 0,
            "diff_percent": 100.0,
            "min_percent": min_percent,
            "ignored_diff_lines": ignored_diff_lines,
            "ignore_percent": ignore_pct,
            "max_ignore_percent": max_ignore_percent,
            "ignore_cap_exceeded": ignore_cap_exceeded,
            "ignore_errors": ignore_errors,
            "files": file_summaries,
            "uncovered": uncovered,
        }

    diff_pct = pct(diff_covered, diff_total)
    passed = diff_pct >= min_percent and not ignore_errors and not ignore_cap_exceeded
    return {
        "passed": passed,
        "skipped": False,
        "diff_covered": diff_covered,
        "diff_total": diff_total,
        "diff_percent": diff_pct,
        "min_percent": min_percent,
        "ignored_diff_lines": ignored_diff_lines,
        "ignore_percent": ignore_pct,
        "max_ignore_percent": max_ignore_percent,
        "ignore_cap_exceeded": ignore_cap_exceeded,
        "ignore_errors": ignore_errors,
        "files": file_summaries,
        "uncovered": uncovered,
    }


def load_ratchet_config(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != RATCHET_SCHEMA:
        raise ValueError(f"{path}: expected schema {RATCHET_SCHEMA!r}, got {data.get('schema')!r}")
    return data


def _effective_floors(config: dict[str, Any], rust_mode: str) -> dict[str, float]:
    floors = {k: float(v) for k, v in config.get("unit_floors", {}).items()}
    if rust_mode == "unit+db":
        for k, v in config.get("full_floors", {}).items():
            floors[k] = float(v)
    return floors


def check_ratchet(
    measured_percents: dict[str, float],
    config: dict[str, Any],
    rust_mode: str = "unit",
) -> dict[str, Any]:
    """Fail if any measured crate/SDK regressed below its floor beyond tolerance."""
    floors = _effective_floors(config, rust_mode)
    max_reg = float(config.get("max_regression_pp", 0.5))
    excluded = set(config.get("excluded_crates", []))
    failures: list[dict[str, Any]] = []
    checked: list[dict[str, Any]] = []

    for name in sorted(measured_percents):
        if name in excluded or name not in floors:
            continue
        actual = round(float(measured_percents[name]), 2)
        floor = floors[name]
        delta = round(actual - floor, 2)
        row = {"component": name, "actual": actual, "floor": floor, "delta_pp": delta}
        checked.append(row)
        if actual + 1e-9 < floor - max_reg:
            failures.append(row)

    return {
        "passed": len(failures) == 0,
        "rust_mode": rust_mode,
        "max_regression_pp": max_reg,
        "checked_count": len(checked),
        "failures": failures,
        "checked": checked,
    }


def update_ratchet(
    measured_percents: dict[str, float],
    config: dict[str, Any],
    rust_mode: str = "unit",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Monotonically raise ratchet floors whenever measured coverage improves.

    Never lowers an existing floor. Raises a floor (rounded down to
    `ratchet_step_pp` with a `ratchet_step_pp` safety cushion) whenever
    `measured >= current_floor + auto_ratchet_min_gain_pp`.
    """
    updated = json.loads(json.dumps(config))
    step = float(updated.get("ratchet_step_pp", 0.5))
    min_gain = float(updated.get("auto_ratchet_min_gain_pp", 1.0))
    excluded = set(updated.get("excluded_crates", []))

    target_key = "full_floors" if rust_mode == "unit+db" else "unit_floors"
    unit_floors: dict[str, float] = {k: float(v) for k, v in updated.get("unit_floors", {}).items()}
    target_floors: dict[str, float] = {k: float(v) for k, v in updated.get(target_key, {}).items()}

    bumps: list[dict[str, Any]] = []
    for name in sorted(measured_percents):
        if name in excluded:
            continue
        actual = round(float(measured_percents[name]), 2)
        candidate = max(0.0, floor_to_step(actual - step, step))
        if rust_mode == "unit+db":
            baseline = target_floors.get(name, unit_floors.get(name))
        else:
            baseline = target_floors.get(name)

        if baseline is None:
            target_floors[name] = candidate
            bumps.append({"component": name, "old_floor": None, "new_floor": candidate, "actual": actual})
        elif actual >= baseline + min_gain and candidate > baseline:
            target_floors[name] = candidate
            bumps.append({"component": name, "old_floor": baseline, "new_floor": candidate, "actual": actual})

    updated[target_key] = {k: target_floors[k] for k in sorted(target_floors)}
    return updated, bumps


def render_gate_markdown(
    diff_result: dict[str, Any] | None,
    ratchet_result: dict[str, Any] | None,
) -> str:
    lines: list[str] = ["## Coverage Gate Results", ""]
    if diff_result is not None:
        if diff_result["skipped"]:
            lines.append(
                f"- **PR Diff Coverage:** skipped (0 executable production lines touched; "
                f"threshold `{diff_result['min_percent']:.1f}%`)"
            )
        else:
            badge = "PASS" if diff_result["passed"] else "FAIL"
            lines.append(
                f"- **PR Diff Coverage:** **{badge}** — "
                f"`{diff_result['diff_percent']:.2f}%` "
                f"({diff_result['diff_covered']:,} / {diff_result['diff_total']:,} lines; "
                f"min `{diff_result['min_percent']:.1f}%`)"
            )
        if diff_result["ignore_cap_exceeded"]:
            lines.append(
                f"- **Ignore Cap:** FAIL — `{diff_result['ignore_percent']:.2f}%` "
                f"exceeds max `{diff_result['max_ignore_percent']:.1f}%`"
            )
        for err in diff_result.get("ignore_errors", []):
            lines.append(f"- **Invalid ignore annotation:** `{err['file']}:{err['line']}` — {err['error']}")
        if diff_result["uncovered"]:
            lines.append("")
            lines.append("### Uncovered Diff Lines (first 40)")
            lines.append("")
            for item in diff_result["uncovered"][:40]:
                lines.append(f"- `{item['file']}:{item['line']}`")

    if ratchet_result is not None:
        badge = "PASS" if ratchet_result["passed"] else "FAIL"
        lines.append("")
        lines.append(
            f"- **Per-Crate Ratchet ({ratchet_result['rust_mode']}):** **{badge}** "
            f"({ratchet_result['checked_count']} checked, tolerance `-{ratchet_result['max_regression_pp']:.1f}pp`)"
        )
        if ratchet_result["failures"]:
            lines.append("")
            lines.append("| Component | Measured | Floor | Delta |")
            lines.append("|---|---:|---:|---:|")
            for row in ratchet_result["failures"]:
                lines.append(
                    f"| `{row['component']}` | {row['actual']:.2f}% | "
                    f"{row['floor']:.2f}% | {row['delta_pp']:+.2f}pp |"
                )

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate PR diff coverage and monotonic ratchet.")
    parser.add_argument("--repo-root", default=".", help="Repository root path")
    parser.add_argument("--lcov", required=True, help="Path to combined LCOV file")
    parser.add_argument(
        "--ratchet-config",
        default=".config/coverage-ratchet.json",
        help="Path to ratchet JSON config",
    )
    parser.add_argument("--base-ref", default=None, help="Git base ref for PR diff gate (e.g. origin/main)")
    parser.add_argument("--head-ref", default="HEAD", help="Git head ref (default: HEAD)")
    parser.add_argument("--rust-mode", choices=("unit", "unit+db"), default="unit")
    parser.add_argument("--check-ratchet", action="store_true", help="Enforce per-crate ratchet floors")
    parser.add_argument("--update-ratchet", action="store_true", help="Monotonically bump ratchet floors")
    parser.add_argument("--out-json", default=None, help="Optional JSON output path")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    lcov_path = Path(args.lcov).resolve()
    ratchet_path = Path(args.ratchet_config)
    if not ratchet_path.is_absolute():
        ratchet_path = (repo_root / ratchet_path).resolve()

    config = load_ratchet_config(ratchet_path)
    pure_prod = compute_pure_prod_from_lcov(lcov_path, repo_root)
    measured = {name: info["pure_prod_line_percent"] for name, info in pure_prod["components"].items()}

    diff_result = None
    if args.base_ref:
        diff_text = git_diff_unified(repo_root, args.base_ref, args.head_ref)
        added = parse_unified_diff_added_lines(diff_text)
        diff_result = evaluate_diff_coverage(
            repo_root=repo_root,
            lcov_path=lcov_path,
            added_by_file=added,
            min_percent=float(config.get("pr_diff_min_percent", 90.0)),
            max_ignore_percent=float(config.get("max_ignore_annotation_percent", 1.0)),
        )

    ratchet_result = None
    if args.check_ratchet:
        ratchet_result = check_ratchet(measured, config, rust_mode=args.rust_mode)

    bumps: list[dict[str, Any]] = []
    if args.update_ratchet:
        updated_cfg, bumps = update_ratchet(measured, config, rust_mode=args.rust_mode)
        if bumps:
            ratchet_path.write_text(json.dumps(updated_cfg, indent=2) + "\n", encoding="utf-8")
            print(f"[coverage-ratchet] raised {len(bumps)} floor(s) in {ratchet_path}", flush=True)
        else:
            print("[coverage-ratchet] no floors eligible for monotonic bump", flush=True)

    md = render_gate_markdown(diff_result, ratchet_result)
    print(md, flush=True)

    if args.out_json:
        Path(args.out_json).write_text(
            json.dumps(
                {
                    "pure_prod": pure_prod,
                    "diff_gate": diff_result,
                    "ratchet_check": ratchet_result,
                    "ratchet_bumps": bumps,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    ok = True
    if diff_result is not None and not diff_result["passed"]:
        ok = False
    if ratchet_result is not None and not ratchet_result["passed"]:
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
