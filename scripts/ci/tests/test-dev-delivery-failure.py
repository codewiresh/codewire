#!/usr/bin/env python3
"""Tests for Dev delivery failure recovery: single-commit revert, bisect midpoint, and N > 8 hand-off (#6173)."""

from __future__ import annotations

import importlib.util
import json
import math
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/ci/deploy/dev-delivery-failure.py"


def load_module():
    spec = importlib.util.spec_from_file_location("dev_delivery_failure", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD = load_module()


def run_git(repo: Path, *args: str) -> str:
    env = dict(os.environ)
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return result.stdout.strip()


def init_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    run_git(path, "init", "--quiet", "--initial-branch=main")
    run_git(path, "config", "user.name", "Fixture Author")
    run_git(path, "config", "user.email", "fixture@example.invalid")
    run_git(path, "config", "commit.gpgsign", "false")
    boundary = path / ".forgejo/merge-queue-boundary"
    boundary.parent.mkdir(parents=True, exist_ok=True)
    boundary.write_text(
        "[auth]\ncrates/codewire-idp/**\n**/*auth*\n"
        "[ci-trust]\n.forgejo/**\nscripts/ci/**\n",
        encoding="utf-8",
    )
    (path / "README.md").write_text("base\n", encoding="utf-8")
    run_git(path, "add", ".")
    run_git(path, "commit", "--quiet", "-m", "base commit")
    return path


def add_commit(repo: Path, rel_path: str, content: str, subject: str, executable: bool = False) -> str:
    target = repo / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    if executable:
        target.chmod(0o755)
    run_git(repo, "add", rel_path)
    run_git(repo, "commit", "--quiet", "-m", subject)
    return run_git(repo, "rev-parse", "HEAD")


class DevDeliveryFailureTests(unittest.TestCase):
    def test_single_commit_plain_and_boundary_classification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp) / "repo")
            base = run_git(repo, "rev-parse", "HEAD")

            plain_sha = add_commit(repo, "docs/guide.md", "hello\n", "docs: update guide")
            plan = MOD.plan_failure(repo, base, plain_sha, "80123", ["acceptance"])
            self.assertEqual(plan["action"], "revert")
            self.assertEqual(plan["target_sha"], plain_sha)
            self.assertEqual(
                plan["pr_title"],
                "revert: docs: update guide (Dev acceptance failed, run 80123)",
            )
            self.assertFalse(plan["needs_review"])
            self.assertEqual(plan["boundary_matches"], [])

            auth_sha = add_commit(
                repo,
                "crates/codewire-idp/src/lib.rs",
                "pub fn ok() {}\n",
                "fix(idp): token ttl",
            )
            boundary_plan = MOD.plan_failure(repo, plain_sha, auth_sha, "80124", ["acceptance"])
            self.assertEqual(boundary_plan["action"], "revert")
            self.assertTrue(boundary_plan["needs_review"])
            self.assertEqual(boundary_plan["boundary_matches"][0]["boundary"], "auth")

            # Mode change on an existing non-boundary file counts as boundary (fail closed).
            (repo / "docs/guide.md").chmod(0o755)
            run_git(repo, "add", "docs/guide.md")
            run_git(repo, "commit", "--quiet", "-m", "chore: chmod docs")
            chmod_sha = run_git(repo, "rev-parse", "HEAD")
            chmod_plan = MOD.plan_failure(repo, auth_sha, chmod_sha, "80125", ["acceptance"])
            self.assertTrue(chmod_plan["needs_review"])
            self.assertEqual(chmod_plan["boundary_matches"][0]["boundary"], "unusual")

            # Symlink anywhere counts as boundary.
            os.symlink("README.md", repo / "link.txt")
            run_git(repo, "add", "link.txt")
            run_git(repo, "commit", "--quiet", "-m", "chore: add symlink")
            symlink_sha = run_git(repo, "rev-parse", "HEAD")
            symlink_plan = MOD.plan_failure(repo, chmod_sha, symlink_sha, "80126", ["acceptance"])
            self.assertTrue(symlink_plan["needs_review"])
            self.assertEqual(symlink_plan["boundary_matches"][0]["boundary"], "unusual")

            # Rename out of a boundary directory still counts at its old path (--no-renames).
            run_git(repo, "mv", "crates/codewire-idp/src/lib.rs", "docs/moved.rs")
            run_git(repo, "commit", "--quiet", "-m", "refactor: move idp file")
            rename_sha = run_git(repo, "rev-parse", "HEAD")
            rename_plan = MOD.plan_failure(repo, symlink_sha, rename_sha, "80127", ["acceptance"])
            self.assertTrue(rename_plan["needs_review"])
            self.assertEqual(rename_plan["boundary_matches"][0]["boundary"], "auth")

            # Missing boundary list on main fails closed.
            (repo / ".forgejo/merge-queue-boundary").unlink()
            run_git(repo, "add", "-u")
            run_git(repo, "commit", "--quiet", "-m", "remove boundary list")
            missing_list_sha = run_git(repo, "rev-parse", "HEAD")
            fail_closed = MOD.classify_commit_boundary(repo, plain_sha, boundary_ref=missing_list_sha)
            self.assertEqual(fail_closed[0]["boundary"], "unknown")

    def test_bisect_midpoint_converges_for_every_culprit_up_to_8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp) / "repo")
            base = run_git(repo, "rev-parse", "HEAD")
            shas = [
                add_commit(repo, f"docs/f{i}.md", f"v{i}\n", f"docs: commit {i}")
                for i in range(1, 9)
            ]

            for n in (2, 3, 4, 5, 7, 8):
                failed = shas[n - 1]
                max_rounds = math.ceil(math.log2(n))
                for culprit_index in range(n):
                    culprit_sha = shas[culprit_index]
                    lo = base
                    hi = failed
                    rounds = 0
                    plan = MOD.plan_failure(repo, lo, hi, "90001", ["acceptance"])
                    while plan["action"] == "bisect":
                        rounds += 1
                        probe = plan["midpoint_sha"]
                        self.assertNotEqual(probe, hi)
                        probe_idx = shas.index(probe)
                        result = "bad" if probe_idx >= culprit_index else "good"
                        plan = MOD.advance_bisect(
                            repo, lo, hi, probe, result, "90001", ["acceptance"]
                        )
                        if result == "good":
                            lo = probe
                        else:
                            hi = probe
                    self.assertEqual(plan["action"], "revert")
                    self.assertEqual(plan["target_sha"], culprit_sha)
                    self.assertLessEqual(rounds, max_rounds)

    def test_range_above_8_and_midpoint_build_failure_hand_off_to_orchestrator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp) / "repo")
            base = run_git(repo, "rev-parse", "HEAD")
            shas = [
                add_commit(repo, f"docs/f{i}.md", f"v{i}\n", f"docs: commit {i}")
                for i in range(1, 10)
            ]
            # N = 9 > 8 -> manual hand-off, never revert whole.
            plan = MOD.plan_failure(repo, base, shas[-1], "90100", ["acceptance", "continuity"])
            self.assertEqual(plan["action"], "manual")
            self.assertEqual(plan["commit_count"], 9)
            self.assertEqual(len(plan["commits"]), 9)
            self.assertEqual(plan["failing_checks"], ["acceptance", "continuity"])
            self.assertIn("never revert a range whole", plan["reason"])

            # Midpoint fails to build -> manual hand-off.
            bisect_plan = MOD.plan_failure(repo, base, shas[3], "90101", ["acceptance"])
            self.assertEqual(bisect_plan["action"], "bisect")
            failed_build = MOD.advance_bisect(
                repo,
                base,
                shas[3],
                bisect_plan["midpoint_sha"],
                "build_failed",
                "90101",
                ["acceptance"],
            )
            self.assertEqual(failed_build["action"], "manual")
            self.assertIn("failed to build", failed_build["reason"])

    def test_prepare_revert_reverts_single_commit_and_refuses_range(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp) / "repo")
            base = run_git(repo, "rev-parse", "HEAD")
            c1 = add_commit(repo, "docs/change.md", "line1\n", "docs: add change")
            c2 = add_commit(repo, "docs/change.md", "line1\nline2\n", "docs: extend change")

            # Refuses multi-commit range (N = 2).
            with self.assertRaises(MOD.DeliveryFailureError):
                MOD.prepare_revert(repo, repo, base, c2, "90200", ["acceptance"])

            # Succeeds for single commit c2 (c1..c2).
            prepared = MOD.prepare_revert(repo, repo, c1, c2, "90201", ["acceptance"])
            self.assertEqual(prepared["action"], "revert_prepared")
            self.assertEqual((repo / "docs/change.md").read_text(encoding="utf-8"), "line1\n")
            self.assertEqual(prepared["revert_sha"], run_git(repo, "rev-parse", "HEAD"))
            self.assertIn("revert: docs: extend change (Dev acceptance failed, run 90201)", prepared["pr_title"])

            # Conflicting revert aborts cleanly and hands off to manual.
            run_git(repo, "checkout", "--quiet", "main")
            conflict = MOD.prepare_revert(
                repo,
                repo,
                base,
                c1,
                "90202",
                ["acceptance"],
                base_ref="main",
                branch="revert/conflict-check",
            )
            self.assertEqual(conflict["action"], "manual")
            self.assertIn("conflicted", conflict["reason"])
            self.assertEqual(run_git(repo, "status", "--porcelain=v1"), "")

    def test_cli_json_output_and_fail_closed_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp) / "repo")
            base = run_git(repo, "rev-parse", "HEAD")
            c1 = add_commit(repo, "docs/a.md", "a\n", "docs: a")
            c2 = add_commit(repo, "docs/b.md", "b\n", "docs: b")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "plan",
                    "--repo",
                    str(repo),
                    "--last-accepted",
                    base,
                    "--failed",
                    c2,
                    "--smoke-run",
                    "90300",
                    "--failing-check",
                    "acceptance",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["action"], "bisect")
            self.assertEqual(payload["midpoint_sha"], c1)

            bad = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "plan",
                    "--repo",
                    str(repo),
                    "--last-accepted",
                    c2,
                    "--failed",
                    base,
                    "--smoke-run",
                    "90301",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("not an ancestor", bad.stderr)


if __name__ == "__main__":
    unittest.main()
