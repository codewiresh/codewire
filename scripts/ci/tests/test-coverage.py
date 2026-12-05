#!/usr/bin/env python3
"""Unit tests for scripts/dev/coverage.py and scripts/dev/coverage_sdk_python.py."""

from __future__ import annotations

import importlib.util
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.dont_write_bytecode = True


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cov = load_module("coverage_mod", ROOT / "scripts" / "dev" / "coverage.py")
py_cov = load_module("coverage_sdk_python_mod", ROOT / "scripts" / "dev" / "coverage_sdk_python.py")


class CoverageTests(unittest.TestCase):
    def test_rust_ignore_regex_filters_tests_and_generated_paths(self) -> None:
        pattern = re.compile(cov.RUST_IGNORE_REGEX)
        ignored = [
            "/home/user/.cargo/registry/src/foo/bar.rs",
            "/rustc/abc/library/core/src/lib.rs",
            "/repo/target/coverage/debug/build/codewire-proto/out/foo.rs",
            "/repo/.tmp/cov/target/foo.rs",
            "/repo/crates/codewire-workspace-hack/src/lib.rs",
            "/repo/crates/codewire-cli-bin/tests/cloud_parity.rs",
            "/repo/crates/codewire-access/src/tests/grant_placement.rs",
            "/repo/crates/codewire-cli/src/commands/tests/core.rs",
            "/repo/crates/codewire-server-core/src/revocation/database_tests.rs",
            "/repo/crates/codewire-billing/src/tests.rs",
            "/repo/crates/codewire-proto/build.rs",
        ]
        for path in ignored:
            self.assertIsNotNone(pattern.search(path), f"expected ignored: {path}")

        kept = [
            "/repo/crates/codewire-audit-text/src/lib.rs",
            "/repo/crates/codewire-server-core/src/revocation/mod.rs",
            "/repo/crates/codewire-dashboard-web/src/routes/login.rs",
            "/repo/crates/codewire-cli/src/commands/run.rs",
        ]
        for path in kept:
            self.assertIsNone(pattern.search(path), f"expected kept: {path}")

    def test_parse_cargo_test_executables_ignores_non_json_and_non_test(self) -> None:
        stdout = "\n".join(
            [
                "running 3 tests",
                '{"reason":"compiler-artifact","profile":{"test":false},"executable":"/tmp/bin/cw"}',
                '{"reason":"compiler-artifact","profile":{"test":true},"executable":"/tmp/deps/crate_a-123"}',
                '{"reason":"compiler-artifact","profile":{"test":true},"executable":null}',
                "not json at all",
            ]
        )
        exes = cov.parse_cargo_test_executables(stdout)
        self.assertEqual(exes, [Path("/tmp/deps/crate_a-123")])

    def test_parse_go_coverprofile_counts_lines_statements_and_lcov(self) -> None:
        profile_text = "\n".join(
            [
                "mode: atomic",
                "codewire.sh/sdk-go/client.go:10.1,12.2 3 2",
                "codewire.sh/sdk-go/client.go:14.1,15.2 2 0",
                "codewire.sh/sdk-go/errors.go:5.1,5.20 1 1",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "coverage.out"
            profile.write_text(profile_text + "\n", encoding="utf-8")
            summary, lcov = cov.parse_go_coverprofile(profile, "codewire.sh/sdk-go", "libs/sdk-go")

        self.assertEqual(summary["statements_covered"], 4)
        self.assertEqual(summary["statements_total"], 6)
        self.assertEqual(summary["statement_percent"], 66.67)
        self.assertEqual(summary["lines_covered"], 4)
        self.assertEqual(summary["lines_total"], 6)
        self.assertIn("SF:libs/sdk-go/client.go", lcov)
        self.assertIn("DA:10,2", lcov)
        self.assertIn("DA:14,0", lcov)
        self.assertIn("SF:libs/sdk-go/errors.go", lcov)

    def test_merge_lcov_and_render_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            for name, body in (("rust", "SF:crates/a/src/lib.rs\nend_of_record\n"), ("go", "SF:libs/sdk-go/a.go\nend_of_record\n")):
                (out / name).mkdir()
                (out / name / "lcov.info").write_text(body, encoding="utf-8")
            cov.merge_lcov_files(out, ["rust", "go"])
            merged = (out / "lcov.info").read_text(encoding="utf-8")
            self.assertIn("crates/a/src/lib.rs", merged)
            self.assertIn("libs/sdk-go/a.go", merged)

        report = {
            "commit": "deadbeef1234",
            "generated_at": "2026-12-02T00:00:00Z",
            "rust_mode": "unit",
            "components": {
                "rust": {
                    "unit_status": "passed",
                    "db_status": "skipped",
                    "lines_covered": 100,
                    "lines_total": 200,
                    "line_percent": 50.0,
                    "function_percent": 60.0,
                    "region_percent": 45.0,
                    "crates": [
                        {
                            "crate": "codewire-alpha",
                            "files": 2,
                            "lines_covered": 100,
                            "lines_total": 200,
                            "line_percent": 50.0,
                            "function_percent": 60.0,
                            "region_percent": 45.0,
                        }
                    ],
                },
                "sdk-go": {
                    "status": "passed",
                    "lines_covered": 75,
                    "lines_total": 100,
                    "line_percent": 75.0,
                    "statements_covered": 76,
                    "statements_total": 100,
                    "statement_percent": 76.0,
                },
            },
        }
        md = cov.render_markdown(report)
        self.assertIn("| Rust workspace | **50.00%** | 100 / 200 |", md)
        self.assertIn("| `codewire-alpha` | 2 | 100 / 200 | 50.00% |", md)
        self.assertIn("| Go SDK (`libs/sdk-go`) | **75.00%** |", md)

    def test_python_sdk_executable_lines(self) -> None:
        sample = "\n".join(
            [
                '"""Module docstring."""',
                "",
                "# Comment line",
                "def add(a: int, b: int) -> int:",
                "    return a + b",
                "",
                "RESULT = add(1, 2)",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "sample.py"
            src.write_text(sample + "\n", encoding="utf-8")
            lines = py_cov.executable_lines(src)
        self.assertIn(4, lines)
        self.assertIn(5, lines)
        self.assertIn(7, lines)
        self.assertNotIn(3, lines)

    def test_ensure_exec_tmpdir_returns_executable_directory(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            chosen = cov.ensure_exec_tmpdir(Path(tmp))
            self.assertTrue(cov.dir_allows_exec(chosen))

    def test_collect_stray_profraws_moves_root_and_crate_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp) / "repo"
            crate_dir = fake_root / "crates" / "sample"
            dest = Path(tmp) / "profraw"
            crate_dir.mkdir(parents=True)
            dest.mkdir()
            (fake_root / "default_1_2.profraw").write_bytes(b"a")
            (crate_dir / "default_3_4.profraw").write_bytes(b"b")
            moved = cov.collect_stray_profraws(fake_root, dest)
            self.assertEqual(moved, 2)
            self.assertEqual(len(list(dest.glob("*.profraw"))), 2)
            self.assertFalse((fake_root / "default_1_2.profraw").exists())
            self.assertFalse((crate_dir / "default_3_4.profraw").exists())


if __name__ == "__main__":
    unittest.main()
