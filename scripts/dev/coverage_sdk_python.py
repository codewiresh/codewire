#!/usr/bin/env python3
"""Zero-dependency Python SDK line coverage collector.

Runs the Python SDK unittest suites under Python's built-in sys.monitoring
(Python 3.12+, falling back to sys.settrace on 3.10-3.11) and computes line
coverage against CPython's bytecode line tables (code.co_lines()) for all
hand-written modules under libs/sdk-python/codewire/.
"""

import argparse
import dis
import json
import os
import sys
import types
import unittest
from pathlib import Path


SDK_TEST_MODULES = (
    "test_sdk",
    "test_transport",
    "test_cw_runtime",
    "test_platform_agents",
    "test_desktop",
)


def executable_lines(source_path: Path) -> set[int]:
    """Return every executable line number in a Python source file."""
    source = source_path.read_text(encoding="utf-8")
    code = compile(source, str(source_path), "exec")
    lines: set[int] = set()

    def walk(co: types.CodeType) -> None:
        for _start, _end, lineno in co.co_lines():
            if lineno is not None and lineno > 0:
                lines.add(lineno)
        for const in co.co_consts:
            if isinstance(const, types.CodeType):
                walk(const)

    walk(code)
    # Exclude pure docstring expression statements compiled as NOP/LOAD_CONST
    # only if co_lines still included them; co_lines on Python 3.12+ already
    # reflects executable bytecode accurately.
    return lines


def discover_sdk_sources(package_dir: Path) -> list[Path]:
    """Return all hand-written Python source files in libs/sdk-python/codewire."""
    files: list[Path] = []
    for path in sorted(package_dir.rglob("*.py")):
        rel = path.relative_to(package_dir)
        # Skip generated proto packages if installed in-place.
        if rel.parts and rel.parts[0] in ("v1", "google", "__pycache__"):
            continue
        files.append(path.resolve())
    return files


def run_with_coverage(
    sdk_dir: Path,
    package_dir: Path,
    repo_root: Path,
    out_dir: Path,
) -> int:
    source_files = discover_sdk_sources(package_dir)
    # Map both source-tree paths and any installed site-packages copy of the
    # same module filename back to the canonical repo source file.
    canonical_by_path: dict[str, Path] = {str(p): p for p in source_files}
    canonical_by_rel: dict[str, Path] = {
        str(p.relative_to(package_dir)): p for p in source_files
    }
    hits: dict[Path, dict[int, int]] = {p: {} for p in source_files}

    def resolve_target(filename: str) -> Path | None:
        direct = canonical_by_path.get(filename)
        if direct is not None:
            return direct
        resolved = os.path.realpath(filename)
        direct = canonical_by_path.get(resolved)
        if direct is not None:
            canonical_by_path[filename] = direct
            return direct
        marker = f"{os.sep}codewire{os.sep}"
        idx = resolved.rfind(marker)
        if idx != -1:
            rel = resolved[idx + len(marker) :]
            mapped = canonical_by_rel.get(rel)
            if mapped is not None:
                canonical_by_path[filename] = mapped
                return mapped
        return None

    use_monitoring = hasattr(sys, "monitoring")
    tool_id = 3  # COVERAGE_ID is 1; use a private free slot if 1 is taken.

    if use_monitoring:
        mon = sys.monitoring
        for candidate in (mon.COVERAGE_ID, 3, 4, 5):
            if mon.get_tool(candidate) is None:
                tool_id = candidate
                break
        mon.use_tool_id(tool_id, "codewire-coverage")

        def on_line(code: types.CodeType, lineno: int) -> object:
            target = resolve_target(code.co_filename)
            if target is not None and lineno > 0:
                file_hits = hits[target]
                file_hits[lineno] = file_hits.get(lineno, 0) + 1
                # Disable future notifications for this (code, line) to keep
                # overhead near zero while recording line execution.
                return mon.DISABLE
            return mon.DISABLE

        mon.register_callback(tool_id, mon.events.LINE, on_line)
        mon.set_events(tool_id, mon.events.LINE)
    else:

        def trace_fn(frame: types.FrameType, event: str, _arg: object) -> object:
            if event == "line":
                target = resolve_target(frame.f_code.co_filename)
                if target is not None and frame.f_lineno > 0:
                    file_hits = hits[target]
                    file_hits[frame.f_lineno] = file_hits.get(frame.f_lineno, 0) + 1
            return trace_fn

        sys.settrace(trace_fn)

    try:
        # Ensure libs/sdk-python is first on sys.path so the source tree
        # codewire package is imported directly alongside generated libs/gen-python.
        sys.path.insert(0, str(sdk_dir))
        gen_python = repo_root / "libs" / "gen-python"
        if gen_python.is_dir() and str(gen_python) not in sys.path:
            sys.path.append(str(gen_python))

        loader = unittest.TestLoader()
        suite = unittest.TestSuite()
        for mod_name in SDK_TEST_MODULES:
            suite.addTests(loader.loadTestsFromName(mod_name))

        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
    finally:
        if use_monitoring:
            mon = sys.monitoring
            mon.set_events(tool_id, 0)
            mon.register_callback(tool_id, mon.events.LINE, None)
            mon.free_tool_id(tool_id)
        else:
            sys.settrace(None)

    out_dir.mkdir(parents=True, exist_ok=True)
    file_reports = []
    lcov_lines: list[str] = []
    total_lines = 0
    total_covered = 0

    for src in source_files:
        exec_lines = sorted(executable_lines(src))
        file_hits = hits[src]
        rel_path = str(src.relative_to(repo_root))
        lines_total = len(exec_lines)
        lines_covered = sum(1 for ln in exec_lines if file_hits.get(ln, 0) > 0)
        total_lines += lines_total
        total_covered += lines_covered
        pct = round((lines_covered / lines_total) * 100.0, 2) if lines_total else 100.0
        file_reports.append(
            {
                "path": rel_path,
                "lines_covered": lines_covered,
                "lines_total": lines_total,
                "line_percent": pct,
            }
        )
        lcov_lines.append("TN:")
        lcov_lines.append(f"SF:{rel_path}")
        for ln in exec_lines:
            lcov_lines.append(f"DA:{ln},{file_hits.get(ln, 0)}")
        lcov_lines.append(f"LF:{lines_total}")
        lcov_lines.append(f"LH:{lines_covered}")
        lcov_lines.append("end_of_record")

    (out_dir / "lcov.info").write_text(
        "\n".join(lcov_lines) + ("\n" if lcov_lines else ""), encoding="utf-8"
    )
    summary = {
        "component": "sdk-python",
        "lines_covered": total_covered,
        "lines_total": total_lines,
        "line_percent": round((total_covered / total_lines) * 100.0, 2) if total_lines else 0.0,
        "files": file_reports,
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return 0 if result.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect Python SDK unit test coverage.")
    parser.add_argument("--out", required=True, help="Output directory for summary.json and lcov.info")
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root path",
    )
    args = parser.parse_args()
    repo_root = Path(args.repo_root).resolve()
    sdk_dir = repo_root / "libs" / "sdk-python"
    package_dir = sdk_dir / "codewire"
    # Scrub ambient Codewire env vars, matching Makefile's test-sdk-python target.
    for key in (
        "CODEWIRE_API_KEY",
        "CODEWIRE_JWT_TOKEN",
        "CODEWIRE_ORGANIZATION_ID",
        "CODEWIRE_ORG_ID",
        "CODEWIRE_API_URL",
        "CODEWIRE_SERVER_URL",
        "CODEWIRE_BASE_URL",
    ):
        os.environ.pop(key, None)
    return run_with_coverage(sdk_dir, package_dir, repo_root, Path(args.out).resolve())


if __name__ == "__main__":
    raise SystemExit(main())
