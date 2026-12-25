#!/usr/bin/env python3
"""Unit tests for coverage collection, workspace RUSTC_WRAPPER, diff-gate, and ratchet."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
import subprocess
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
gate = load_module("coverage_diff_gate_mod", ROOT / "scripts" / "dev" / "coverage_diff_gate.py")
py_cov = load_module("coverage_sdk_python_mod", ROOT / "scripts" / "dev" / "coverage_sdk_python.py")

WRAPPER = ROOT / "scripts" / "dev" / "coverage-rustc-wrapper.sh"
RATCHET_PATH = ROOT / ".config" / "coverage-ratchet.json"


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
            "/repo/crates/codewire-orchestration/src/connect/host_agent/database_tests/relay.rs",
            "/repo/crates/codewire-local-vmm/src/bin/codewire-local-vmm-smoke/main.rs",
            "/repo/crates/codewire-local-vmm/src/bin/codewire-local-codex-bridge-smoke.rs",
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
            for name, body in (
                ("rust", "SF:crates/a/src/lib.rs\nend_of_record\n"),
                ("go", "SF:libs/sdk-go/a.go\nend_of_record\n"),
            ):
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
                    "pure_prod_line_percent": 42.5,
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
        self.assertIn("prod 42.50%", md)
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
        tmp_parent = ROOT / ".tmp"
        tmp_parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=tmp_parent) as tmp:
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


class WorkspaceWrapperTests(unittest.TestCase):
    def _make_exec(self, path: Path, body: str) -> Path:
        path.write_text(body, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def test_workspace_wrapper_instruments_only_selected_workspace_crates_and_reuses_inner_cache(
        self,
    ) -> None:
        tmp_parent = ROOT / ".tmp"
        tmp_parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=tmp_parent) as tmp:
            t = Path(tmp)
            fake_rustc = self._make_exec(
                t / "fake-rustc",
                '#!/usr/bin/env bash\nprintf "RUSTC|%s\\n" "$*"\n',
            )
            fake_sccache = self._make_exec(
                t / "sccache",
                '#!/usr/bin/env bash\nprintf "SCCACHE|TARGET=%s|%s\\n" "${CARGO_TARGET_DIR:-}" "$*"\n',
            )
            fake_repo = t / "repo"
            fake_repo.mkdir()

            def run_wrap(args: list[str], crates_filter: str = "") -> str:
                env = os.environ.copy()
                env["CODEWIRE_COVERAGE_REPO_ROOT"] = str(fake_repo)
                env["CODEWIRE_COVERAGE_INNER_RUSTC_WRAPPER"] = str(fake_sccache)
                env["CARGO_TARGET_DIR"] = "/tmp/per-worktree-target"
                if crates_filter:
                    env["CODEWIRE_COVERAGE_CRATES"] = crates_filter
                else:
                    env.pop("CODEWIRE_COVERAGE_CRATES", None)
                res = subprocess.run(
                    [str(WRAPPER), str(fake_rustc), *args],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                return res.stdout.strip()

            # 1. Workspace crate -> direct rustc with -C instrument-coverage (bypasses sccache)
            out = run_wrap(["--crate-name", "codewire_billing", "crates/codewire-billing/src/lib.rs"])
            self.assertTrue(out.startswith("RUSTC|"))
            self.assertIn("-C instrument-coverage", out)

            # 2. Third-party dependency -> delegated to sccache WITHOUT -C instrument-coverage
            #    and with CARGO_TARGET_DIR unset for cross-worktree cache portability
            out = run_wrap(["--crate-name", "serde", "/home/user/.cargo/registry/src/serde/lib.rs"])
            self.assertTrue(out.startswith("SCCACHE|TARGET=|"))
            self.assertNotIn("instrument-coverage", out)

            # 3. codewire-workspace-hack and build.rs -> delegated to sccache uninstrumented
            out = run_wrap(["--crate-name", "hack", "crates/codewire-workspace-hack/src/lib.rs"])
            self.assertTrue(out.startswith("SCCACHE|"))
            self.assertNotIn("instrument-coverage", out)

            out = run_wrap(["--crate-name", "build_script", "crates/codewire-billing/build.rs"])
            self.assertTrue(out.startswith("SCCACHE|"))
            self.assertNotIn("instrument-coverage", out)

            # 4. Non-test proc-macro -> uninstrumented; proc-macro --test -> instrumented
            out = run_wrap(
                ["--crate-type", "proc-macro", "crates/codewire-prost-debug-redact/src/lib.rs"]
            )
            self.assertTrue(out.startswith("SCCACHE|"))
            self.assertNotIn("instrument-coverage", out)

            out = run_wrap(
                [
                    "--crate-type",
                    "proc-macro",
                    "--test",
                    "crates/codewire-prost-debug-redact/src/lib.rs",
                ]
            )
            self.assertTrue(out.startswith("RUSTC|"))
            self.assertIn("-C instrument-coverage", out)

            # 5. Scoped CODEWIRE_COVERAGE_CRATES instruments ONLY changed crates
            out_match = run_wrap(
                ["--crate-name", "codewire_billing", "crates/codewire-billing/src/lib.rs"],
                crates_filter="codewire-billing,codewire-access",
            )
            self.assertTrue(out_match.startswith("RUSTC|"))
            self.assertIn("-C instrument-coverage", out_match)

            out_other = run_wrap(
                ["--crate-name", "codewire_cli", "crates/codewire-cli/src/lib.rs"],
                crates_filter="codewire-billing,codewire-access",
            )
            self.assertTrue(out_other.startswith("SCCACHE|"))
            self.assertNotIn("instrument-coverage", out_other)

            # 6. Probe call (rustc -vV) passes through uninstrumented
            out_probe = run_wrap(["-vV"])
            self.assertTrue(out_probe.startswith("SCCACHE|"))
            self.assertNotIn("instrument-coverage", out_probe)

    def test_configure_rust_coverage_env_defaults_to_workspace_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            env = cov.configure_rust_coverage_env(
                root=ROOT,
                base_env={"CODEWIRE_LOCAL_RUST_CACHE": "off"},
                target_dir=t / "target",
                exec_tmpdir=t / "tmp",
                instrument_deps=False,
                scoped_crates=["codewire-billing", "codewire-access"],
            )
            self.assertEqual(env["RUSTC_WRAPPER"], str(WRAPPER))
            self.assertEqual(env["CODEWIRE_COVERAGE_CRATES"], "codewire-access,codewire-billing")
            self.assertNotIn("RUSTFLAGS", env)
            self.assertNotIn("CODEWIRE_COVERAGE_INNER_RUSTC_WRAPPER", env)

            legacy = cov.configure_rust_coverage_env(
                root=ROOT,
                base_env={},
                target_dir=t / "target",
                exec_tmpdir=t / "tmp",
                instrument_deps=True,
                scoped_crates=None,
            )
            self.assertIn("-C instrument-coverage", legacy["RUSTFLAGS"])


class DiffGateAndRatchetTests(unittest.TestCase):
    def test_analyze_rust_source_strips_inline_cfg_test_and_audits_ignore_markers(self) -> None:
        src = "\n".join(
            [
                "pub fn prod_before() -> usize {",  # 1
                '    let s = "{ not a brace }";',  # 2
                "    if s.is_empty() {",  # 3
                "        unreachable!(); // coverage:ignore - literal is non-empty",  # 4
                "    }",  # 5
                "    1",  # 6
                "}",  # 7
                "",  # 8
                "#[cfg(test)]",  # 9
                "mod tests {",  # 10
                "    #[test]",  # 11
                "    fn t() {",  # 12
                '        let _ = "}}}";',  # 13
                "        assert_eq!(1, 1);",  # 14
                "    }",  # 15
                "}",  # 16
                "",  # 17
                "pub fn prod_after() -> usize {",  # 18
                "    42",  # 19
                "}",  # 20
            ]
        )
        res = gate.analyze_rust_source(src)
        self.assertEqual(res["test_lines"], set(range(9, 17)))
        self.assertEqual(res["ignored_lines"], {4})
        self.assertEqual(res["ignore_errors"], [])
        self.assertNotIn(18, res["test_lines"])
        self.assertNotIn(19, res["test_lines"])

        bad = "fn x() { panic!(); // coverage:ignore\n}\n"
        bad_res = gate.analyze_rust_source(bad)
        self.assertEqual(len(bad_res["ignore_errors"]), 1)
        self.assertIn("requires '- <reason>'", bad_res["ignore_errors"][0]["error"])

    def test_evaluate_diff_coverage_enforces_90_percent_and_ignore_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            src_rel = "crates/codewire-demo/src/lib.rs"
            src_path = repo / src_rel
            src_path.parent.mkdir(parents=True)
            src_lines = [f"let x{i} = {i};" for i in range(1, 11)] + [
                "#[cfg(test)]",
                "mod tests {",
                "    fn helper() { let y = 1; }",
                "}",
            ]
            src_path.write_text("\n".join(src_lines) + "\n", encoding="utf-8")

            # 9 of 10 prod lines covered -> 90.0% PASS (inline test line 13 uncovered is ignored)
            lcov_pass = repo / "pass.lcov"
            lcov_pass.write_text(
                "\n".join(
                    [f"SF:{src_path}"]
                    + [f"DA:{i},1" for i in range(1, 10)]
                    + ["DA:10,0", "DA:13,0", "end_of_record"]
                )
                + "\n",
                encoding="utf-8",
            )
            added = {src_rel: set(range(1, 15))}
            r_pass = gate.evaluate_diff_coverage(repo, lcov_pass, added, min_percent=90.0)
            self.assertTrue(r_pass["passed"])
            self.assertEqual(r_pass["diff_covered"], 9)
            self.assertEqual(r_pass["diff_total"], 10)
            self.assertEqual(r_pass["diff_percent"], 90.0)
            self.assertEqual(r_pass["uncovered"], [{"file": src_rel, "line": 10}])

            # 8 of 10 prod lines covered -> 80.0% FAIL
            lcov_fail = repo / "fail.lcov"
            lcov_fail.write_text(
                "\n".join(
                    [f"SF:{src_path}"]
                    + [f"DA:{i},1" for i in range(1, 9)]
                    + ["DA:9,0", "DA:10,0", "end_of_record"]
                )
                + "\n",
                encoding="utf-8",
            )
            r_fail = gate.evaluate_diff_coverage(repo, lcov_fail, added, min_percent=90.0)
            self.assertFalse(r_fail["passed"])
            self.assertEqual(r_fail["diff_percent"], 80.0)
            self.assertEqual(len(r_fail["uncovered"]), 2)

            # Abusing coverage:ignore beyond 1% cap fails even if remaining lines are 100%
            src_lines[9] = "let x10 = 10; // coverage:ignore - defensive"
            src_path.write_text("\n".join(src_lines) + "\n", encoding="utf-8")
            r_cap = gate.evaluate_diff_coverage(
                repo, lcov_pass, added, min_percent=90.0, max_ignore_percent=1.0
            )
            self.assertFalse(r_cap["passed"])
            self.assertTrue(r_cap["ignore_cap_exceeded"])

    def test_changed_components_and_unified_diff_parser(self) -> None:
        diff = "\n".join(
            [
                "diff --git a/crates/codewire-billing/src/credit.rs b/crates/codewire-billing/src/credit.rs",
                "--- a/crates/codewire-billing/src/credit.rs",
                "+++ b/crates/codewire-billing/src/credit.rs",
                "@@ -10,0 +11,3 @@",
                "+a",
                "+b",
                "+c",
                "@@ -20,2 +23,0 @@",
                "-old1",
                "-old2",
                "@@ -30 +31 @@",
                "+single",
            ]
        )
        added = gate.parse_unified_diff_added_lines(diff)
        self.assertEqual(added, {"crates/codewire-billing/src/credit.rs": {11, 12, 13, 31}})

        changed = gate.changed_components_from_paths(
            [
                "crates/codewire-billing/src/credit.rs",
                "crates/codewire-proto/src/lib.rs",
                "crates/codewire-workspace-hack/src/lib.rs",
                "crates/codewire-cli/src/commands/tests/foo.rs",
                "libs/sdk-ts/src/artifacts.ts",
                "libs/gen-go/v1/foo.pb.go",
                "docs/README.md",
            ]
        )
        self.assertEqual(changed["rust_crates"], ["codewire-billing"])
        self.assertEqual(changed["sdks"], ["sdk-ts"])

    def test_ratchet_check_and_monotonic_auto_update(self) -> None:
        cfg = {
            "schema": gate.RATCHET_SCHEMA,
            "pr_diff_min_percent": 90.0,
            "max_regression_pp": 0.5,
            "auto_ratchet_min_gain_pp": 1.0,
            "ratchet_step_pp": 0.5,
            "excluded_crates": ["codewire-proto"],
            "unit_floors": {"codewire-billing": 18.0, "codewire-access": 90.0},
            "full_floors": {"codewire-billing": 54.5},
        }
        # Within 0.5pp tolerance passes
        ok = gate.check_ratchet({"codewire-billing": 17.6, "codewire-access": 90.2}, cfg, "unit")
        self.assertTrue(ok["passed"])

        # Drop > 0.5pp fails
        bad = gate.check_ratchet({"codewire-billing": 17.4, "codewire-access": 90.0}, cfg, "unit")
        self.assertFalse(bad["passed"])
        self.assertEqual(bad["failures"][0]["component"], "codewire-billing")

        # unit+db uses full_floors override for codewire-billing
        bad_db = gate.check_ratchet({"codewire-billing": 53.0}, cfg, "unit+db")
        self.assertFalse(bad_db["passed"])
        self.assertEqual(bad_db["failures"][0]["floor"], 54.5)

        # Monotonic auto-ratchet raises improved floor, never lowers regressed floor, adds new crate
        updated, bumps = gate.update_ratchet(
            {
                "codewire-billing": 25.3,  # +7.3pp gain -> floor raised to 24.5
                "codewire-access": 85.0,  # regressed -> floor MUST NOT drop below 90.0
                "codewire-new": 62.7,  # new crate -> seeded at 62.0
                "codewire-proto": 0.0,  # excluded -> ignored
            },
            cfg,
            "unit",
        )
        self.assertEqual(updated["unit_floors"]["codewire-billing"], 24.5)
        self.assertEqual(updated["unit_floors"]["codewire-access"], 90.0)
        self.assertEqual(updated["unit_floors"]["codewire-new"], 62.0)
        self.assertNotIn("codewire-proto", updated["unit_floors"])
        self.assertEqual(len(bumps), 2)

    def test_checked_in_ratchet_config_is_valid(self) -> None:
        cfg = gate.load_ratchet_config(RATCHET_PATH)
        self.assertEqual(cfg["pr_diff_min_percent"], 90.0)
        self.assertGreaterEqual(len(cfg["unit_floors"]), 55)
        self.assertIn("sdk-ts", cfg["unit_floors"])
        self.assertIn("sdk-python", cfg["unit_floors"])
        self.assertIn("sdk-go", cfg["unit_floors"])
        self.assertIn("codewire-billing", cfg["full_floors"])
        for k, v in cfg["unit_floors"].items():
            self.assertGreaterEqual(v, 0.0, k)
            self.assertLessEqual(v, 100.0, k)

    def test_cli_help_renders_cleanly(self) -> None:
        for script in ("scripts/dev/coverage.py", "scripts/dev/coverage_diff_gate.py"):
            res = subprocess.run(
                [sys.executable, "-I", "-B", str(ROOT / script), "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{script} --help failed: {res.stderr}")


if __name__ == "__main__":
    unittest.main()
