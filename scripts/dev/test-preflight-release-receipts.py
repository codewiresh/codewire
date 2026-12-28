#!/usr/bin/env python3
"""Unit tests for scripts/dev/preflight-release-receipts.py with mocked `fj`."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/dev/preflight-release-receipts.py"

MOCK_FJ_SOURCE = """#!/usr/bin/env python3
import json
import os
import sys

state_path = os.environ["MOCK_FJ_STATE"]
with open(state_path, encoding="utf-8") as fh:
    state = json.load(fh)

if state.get("fail_all"):
    sys.stderr.write("mock fj failure\\n")
    raise SystemExit(1)

args = sys.argv[1:]
# Strip leading -C <dir>
if len(args) >= 2 and args[0] == "-C":
    args = args[2:]

assert args[:2] == ["actions", "runs"], f"unexpected fj args: {args}"
sub = args[2]
rest = args[3:]

if sub == "list":
    workflow = None
    head = None
    event = None
    status = None
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--workflow":
            workflow = rest[i + 1]
            i += 2
        elif tok == "--head":
            head = rest[i + 1]
            i += 2
        elif tok == "--event":
            event = rest[i + 1]
            i += 2
        elif tok == "--status":
            status = rest[i + 1]
            i += 2
        elif tok in ("-R", "-L", "--output"):
            i += 2
        else:
            i += 1
    runs = []
    for run in state.get("runs", []):
        if workflow and run.get("workflow") != workflow:
            continue
        if head and run.get("head_sha") != head:
            continue
        if event and run.get("event") != event:
            continue
        if status and run.get("status") != status:
            continue
        runs.append(run)
    print(json.dumps({"schema_version": 1, "runs": runs}))
elif sub == "view":
    run_id = None
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in ("-R", "--output"):
            i += 2
        else:
            run_id = str(tok)
            i += 1
    view = state["views"][run_id]
    print(json.dumps(view))
elif sub == "logs":
    run_id = None
    job_id = None
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--job":
            job_id = str(rest[i + 1])
            i += 2
        elif tok == "-R":
            i += 2
        else:
            run_id = str(tok)
            i += 1
    log = state["logs"][f"{run_id}:{job_id}"]
    sys.stdout.write(log)
else:
    raise SystemExit(f"unexpected fj subcommand: {sub}")
"""


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _add_green_ci(state: dict, run_id: int, sha: str, *, tested_tree: bool = False) -> None:
    run = {
        "id": run_id,
        "head_sha": sha,
        "workflow": "ci.yaml",
        "status": "success",
        "event": "push",
        "ref": "main",
    }
    state["runs"].append(run)
    jobs = [
        {"id": run_id * 10 + 1, "run_id": run_id, "name": "Verification selection", "status": "success", "attempt": 1},
        {"id": run_id * 10 + 2, "run_id": run_id, "name": "Required verification", "status": "success", "attempt": 1},
    ]
    if not tested_tree:
        jobs.append(
            {"id": run_id * 10 + 3, "run_id": run_id, "name": "Policy verification", "status": "success", "attempt": 1}
        )
    state["views"][str(run_id)] = {"schema_version": 1, "run": run, "jobs": jobs}
    state["logs"][f"{run_id}:{run_id * 10 + 1}"] = (
        "2026-12-09T20:00:00Z classification=changed\n"
        "2026-12-09T20:00:01Z selection=|valid:v3|policy|complete|\n"
    )
    if tested_tree:
        state["logs"][f"{run_id}:{run_id * 10 + 2}"] = (
            "2026-12-09T20:00:05Z required verification: exact tested tree from PR #42 run 999 accepted\n"
        )


def _add_dev_smoke(
    state: dict,
    run_id: int,
    head_sha: str,
    source_sha: str,
    *,
    run_status: str = "success",
    reported_status: str = "success",
    deploy_run_id: int = 88001,
) -> None:
    run = {
        "id": run_id,
        "head_sha": head_sha,
        "workflow": "dev-deployment-smoke-receipt.yaml",
        "status": run_status,
        "event": "",
        "ref": "main",
    }
    state["runs"].append(run)
    job_id = run_id * 10 + 1
    state["views"][str(run_id)] = {
        "schema_version": 1,
        "run": run,
        "jobs": [
            {
                "id": job_id,
                "run_id": run_id,
                "name": "Record deploy-owned dev smoke result",
                "status": run_status,
                "attempt": 1,
            }
        ],
    }
    deploy_commit = "b" * 40
    state["logs"][f"{run_id}:{job_id}"] = (
        f"2026-12-09T20:10:00Z Deploy run {deploy_run_id} reported {reported_status} "
        f"for source {source_sha} at deploy commit {deploy_commit}.\n"
    )


def _add_dry_run(
    state: dict,
    run_id: int,
    head_sha: str,
    *,
    event: str = "push",
    run_status: str = "success",
    dispatch_source: str | None = None,
    assembly_status: str = "success",
    mac_walk_status: str = "success",
    mac_walk_pass_line: bool = True,
) -> None:
    run = {
        "id": run_id,
        "head_sha": head_sha,
        "workflow": "cw-release-dry-run.yaml",
        "status": run_status,
        "event": event,
        "ref": "main",
    }
    state["runs"].append(run)
    refuse_id = run_id * 10 + 1
    assemble_id = run_id * 10 + 2
    walk_id = run_id * 10 + 3
    state["views"][str(run_id)] = {
        "schema_version": 1,
        "run": run,
        "jobs": [
            {"id": refuse_id, "run_id": run_id, "name": "Refuse anything but protected main", "status": "success", "attempt": 1},
            {
                "id": assemble_id,
                "run_id": run_id,
                "name": "Assemble and verify the unsigned four-target delivery",
                "status": assembly_status,
                "attempt": 1,
            },
            {
                "id": walk_id,
                "run_id": run_id,
                "name": "Walk a local VM on the Mac",
                "status": mac_walk_status,
                "attempt": 1,
            },
        ],
    }
    if dispatch_source:
        state["logs"][f"{run_id}:{refuse_id}"] = (
            f"2026-12-09T20:15:00Z dispatch source: {dispatch_source} on main {head_sha}\n"
        )
    else:
        state["logs"][f"{run_id}:{refuse_id}"] = "2026-12-09T20:15:00Z protected main verified\n"
    state["logs"][f"{run_id}:{assemble_id}"] = (
        "2026-12-09T20:20:00Z cw-release: verified targets=4 version=v0.4.70 runtime_equal=true signed=false\n"
    )
    state["logs"][f"{run_id}:{walk_id}"] = (
        "2026-12-09T20:25:00Z local-vm: all checks PASS\n"
        if mac_walk_pass_line
        else "2026-12-09T20:25:00Z local-vm: skipped\n"
    )


class TestPreflightReleaseReceipts(unittest.TestCase):
    def setUp(self) -> None:
        tmp_base = ROOT / ".tmp"
        tmp_base.mkdir(exist_ok=True)
        self.td = tempfile.TemporaryDirectory(dir=tmp_base, prefix="preflight-receipts-test.")
        self.tmp = Path(self.td.name)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-q", "-b", "main")
        _git(self.repo, "config", "user.name", "Test")
        _git(self.repo, "config", "user.email", "test@example.invalid")
        _git(self.repo, "config", "commit.gpgsign", "false")

        # Minimal dry-run workflow and cw_release.py so ancestor reuse logic works.
        wf = self.repo / ".gitea/workflows/cw-release-dry-run.yaml"
        wf.parent.mkdir(parents=True)
        wf.write_text(
            "on:\n  push:\n    branches:\n      - main\n    paths:\n      - 'crates/codewire-cli/**'\n",
            encoding="utf-8",
        )
        cw_rel = self.repo / "scripts/ci/release/cw_release.py"
        cw_rel.parent.mkdir(parents=True)
        cw_rel.write_text(
            "SOURCE_PATHSPEC = ('crates/codewire-cli',)\n"
            "def is_excluded_non_cli_source(path: str) -> bool:\n"
            "    return path.endswith('.md')\n",
            encoding="utf-8",
        )
        cli_file = self.repo / "crates/codewire-cli/src/main.rs"
        cli_file.parent.mkdir(parents=True)
        cli_file.write_text("fn main() {}\n", encoding="utf-8")
        docs_file = self.repo / "docs/README.md"
        docs_file.parent.mkdir(parents=True)
        docs_file.write_text("v1\n", encoding="utf-8")

        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "c1: base")
        self.c1 = _git(self.repo, "rev-parse", "HEAD")

        docs_file.write_text("v2\n", encoding="utf-8")
        _git(self.repo, "commit", "-q", "-am", "c2: docs only")
        self.c2 = _git(self.repo, "rev-parse", "HEAD")

        cli_file.write_text("fn main() { println!(\"v3\"); }\n", encoding="utf-8")
        _git(self.repo, "commit", "-q", "-am", "c3: cli change")
        self.c3 = _git(self.repo, "rev-parse", "HEAD")

        self.mock_fj = self.tmp / "mock-fj"
        _make_executable(self.mock_fj, MOCK_FJ_SOURCE)

        self.pin_ok = self.tmp / "pin-ok.py"
        _make_executable(self.pin_ok, "#!/usr/bin/env python3\nraise SystemExit(0)\n")

        self.pair_ok = self.tmp / "pair-ok.sh"
        _make_executable(self.pair_ok, "#!/usr/bin/env bash\nexit 0\n")

    def tearDown(self) -> None:
        self.td.cleanup()

    def _run(
        self,
        state: dict,
        *,
        commit: str,
        main_sha: str | None = None,
        pin_tool: Path | None = None,
        pair_tool: Path | None = None,
        extra_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        state_file = self.tmp / "state.json"
        state_file.write_text(json.dumps(state), encoding="utf-8")
        env = os.environ.copy()
        env["PREFLIGHT_FJ_BIN"] = str(self.mock_fj)
        env["MOCK_FJ_STATE"] = str(state_file)
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--commit",
                commit,
                "--main",
                main_sha or self.c3,
                "--remote",
                "origin",
                "--repo-root",
                str(self.repo),
                "--workspace-pin-tool",
                str(pin_tool or self.pin_ok),
                "--support-pair-tool",
                str(pair_tool or self.pair_ok),
                *(extra_args or []),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_pass_exact_commit(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 1001, self.c3)
        _add_dev_smoke(state, 1002, self.c3, self.c3)
        _add_dry_run(state, 1003, self.c3)

        res = self._run(state, commit=self.c3)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("release-tag receipts: OK", res.stdout)
        self.assertIn("ci.yaml: run 1001", res.stdout)
        self.assertIn("dev-deployment-smoke-receipt.yaml: run 1002", res.stdout)
        self.assertIn("cw-release-dry-run.yaml: run 1003", res.stdout)

    def test_pass_tested_tree_and_ancestor_dry_run_reuse(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 2001, self.c2, tested_tree=True)
        # Dev smoke receipt dispatched when main was already at c3, reporting source c2.
        _add_dev_smoke(state, 2002, self.c3, self.c2)
        # Dry run verified c1; c2 only changed docs/README.md.
        _add_dry_run(state, 2003, self.c1)

        res = self._run(state, commit=self.c2)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("unchanged CLI/runtime inputs", res.stdout)

    def test_pass_dispatched_dry_run(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 2101, self.c1)
        _add_dev_smoke(state, 2102, self.c3, self.c1)
        _add_dry_run(state, 2103, self.c3, event="workflow_dispatch", dispatch_source=self.c1)

        res = self._run(state, commit=self.c1)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("cw-release-dry-run.yaml: run 2103", res.stdout)

    def test_refuse_missing_dry_run_and_suggest_newest_green_commit(self) -> None:
        # c1 and c2 are fully green; c3 changed CLI so c1's dry run cannot be reused.
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 3001, self.c1)
        _add_dev_smoke(state, 3002, self.c1, self.c1)
        _add_dry_run(state, 3003, self.c1)

        _add_green_ci(state, 3011, self.c2)
        _add_dev_smoke(state, 3012, self.c2, self.c2)

        _add_green_ci(state, 3021, self.c3)
        _add_dev_smoke(state, 3022, self.c3, self.c3)

        res = self._run(state, commit=self.c3)
        self.assertEqual(res.returncode, 1)
        self.assertIn("[MISSING   ] cw-release-dry-run.yaml: exact-commit-dry-run-not-verified", res.stderr)
        self.assertIn(f"newest main commit with all required receipts green: {self.c2}", res.stderr)

    def test_refuse_dry_run_skipped_mac_walk(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 4001, self.c1)
        _add_dev_smoke(state, 4002, self.c1, self.c1)
        _add_dry_run(state, 4003, self.c1)

        _add_green_ci(state, 4011, self.c3)
        _add_dev_smoke(state, 4012, self.c3, self.c3)
        _add_dry_run(state, 4013, self.c3, mac_walk_status="skipped")

        res = self._run(state, commit=self.c3)
        self.assertEqual(res.returncode, 1)
        self.assertIn("exact-commit-dry-run-mac-walk-not-walked", res.stderr)
        self.assertIn(f"newest main commit with all required receipts green: {self.c1}", res.stderr)

    def test_refuse_running_dry_run(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 4101, self.c1)
        _add_dev_smoke(state, 4102, self.c1, self.c1)
        _add_dry_run(state, 4103, self.c1)

        _add_green_ci(state, 4111, self.c3)
        _add_dev_smoke(state, 4112, self.c3, self.c3)
        _add_dry_run(state, 4113, self.c3, run_status="running")

        res = self._run(state, commit=self.c3)
        self.assertEqual(res.returncode, 1)
        self.assertIn("[RUNNING   ] cw-release-dry-run.yaml: run 4113 is still running", res.stderr)
        self.assertIn(f"newest main commit with all required receipts green: {self.c1}", res.stderr)

    def test_refuse_failed_dev_smoke(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 5001, self.c1)
        _add_dev_smoke(state, 5002, self.c1, self.c1)
        _add_dry_run(state, 5003, self.c1)

        _add_green_ci(state, 5011, self.c3)
        _add_dev_smoke(state, 5012, self.c3, self.c3, run_status="failure", reported_status="failure")
        _add_dry_run(state, 5013, self.c3)

        res = self._run(state, commit=self.c3)
        self.assertEqual(res.returncode, 1)
        self.assertIn("[FAILED    ] dev-deployment-smoke-receipt.yaml: run 5012 reported failure", res.stderr)
        self.assertIn(f"newest main commit with all required receipts green: {self.c1}", res.stderr)

    def test_refuse_superseded_ci_and_ignore_scheduled_run(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 6001, self.c1)
        _add_dev_smoke(state, 6002, self.c1, self.c1)
        _add_dry_run(state, 6003, self.c1)

        # c3 has a superseded push run (6011) and a newer scheduled run (6012) that must be ignored.
        _add_green_ci(state, 6011, self.c3)
        state["logs"]["6011:60111"] = (
            "2026-12-09T20:00:00Z classification=changed\n"
            "2026-12-09T20:00:01Z selection=|valid:v3|policy|complete|\n"
            f"2026-12-09T20:00:02Z superseded by {self.c3}: main's queued run verifies\n"
        )
        _add_green_ci(state, 6012, self.c3)
        state["logs"]["6012:60121"] = "2026-12-09T20:01:00Z classification=scheduled\n"
        _add_dev_smoke(state, 6013, self.c3, self.c3)
        _add_dry_run(state, 6014, self.c3)

        res = self._run(state, commit=self.c3)
        self.assertEqual(res.returncode, 1)
        self.assertIn("[SUPERSEDED] ci.yaml: run 6011 was superseded", res.stderr)
        self.assertIn(f"newest main commit with all required receipts green: {self.c1}", res.stderr)

    def test_fallback_skips_commit_missing_support_pair(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 7001, self.c1)
        _add_dev_smoke(state, 7002, self.c1, self.c1)
        _add_dry_run(state, 7003, self.c1)

        _add_green_ci(state, 7011, self.c2)
        _add_dev_smoke(state, 7012, self.c2, self.c2)

        _add_green_ci(state, 7021, self.c3)
        _add_dev_smoke(state, 7022, self.c3, self.c3)

        pair_reject_c2 = self.tmp / "pair-reject-c2.sh"
        _make_executable(
            pair_reject_c2,
            f'#!/usr/bin/env bash\n[ "$1" != "{self.c2}" ] || exit 1\nexit 0\n',
        )

        res = self._run(state, commit=self.c3, pair_tool=pair_reject_c2)
        self.assertEqual(res.returncode, 1)
        self.assertIn(f"newest main commit with all required receipts green: {self.c1}", res.stderr)

    def test_server_only_passes_without_dry_run(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 8001, self.c3)
        _add_dev_smoke(state, 8002, self.c3, self.c3)

        res = self._run(state, commit=self.c3, extra_args=["--server-only"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("release-tag receipts: OK (server-only)", res.stdout)
        self.assertIn("cw-release-dry-run.yaml: deferred to cli-release.yaml", res.stdout)

    def test_server_only_refuses_failed_dev_smoke_and_suggests_without_dry_run(self) -> None:
        state: dict = {"runs": [], "views": {}, "logs": {}}
        _add_green_ci(state, 8101, self.c2)
        _add_dev_smoke(state, 8102, self.c2, self.c2)

        _add_green_ci(state, 8111, self.c3)
        _add_dev_smoke(state, 8112, self.c3, self.c3, run_status="failure", reported_status="failure")

        res = self._run(state, commit=self.c3, extra_args=["--server-only"])
        self.assertEqual(res.returncode, 1)
        self.assertIn("[FAILED    ] dev-deployment-smoke-receipt.yaml: run 8112 reported failure", res.stderr)
        self.assertNotIn("cw-release-dry-run.yaml", res.stderr)
        self.assertIn(f"newest main commit with all required receipts green: {self.c2}", res.stderr)

    def test_fail_closed_when_fj_errors(self) -> None:
        res = self._run({"fail_all": True, "runs": [], "views": {}, "logs": {}}, commit=self.c3)
        self.assertEqual(res.returncode, 1)
        self.assertIn("cannot verify Forgejo release-tag receipts", res.stderr)


if __name__ == "__main__":
    unittest.main()
