#!/usr/bin/env python3
"""Pre-push release-tag receipt guard.

Checks Forgejo (via `fj`) before pushing a canonical vMAJOR.MINOR.PATCH tag so
tags that `.gitea/workflows/deploy-prod.yaml` is guaranteed to reject fail fast
locally.

Required exact-commit receipts:
  - ci.yaml (non-scheduled, non-superseded main push run passing Required
    verification and verifying at least one capability group or an accepted
    exact-tested-tree PR run)
  - dev-deployment-smoke-receipt.yaml (green receipt reporting success for the
    exact source commit)
  - cw-release-dry-run.yaml (green four-target dry run with a passing Mac local
    VM walk for the exact commit, or an ancestor on main whose dry-run workflow
    and cw_release.py source inputs are byte-identical)

When any receipt is missing, failed, or still running, prints which receipt(s)
failed and walks recent `main` history to suggest the newest commit that
already has all required receipts (plus workspace pin and support pair) green.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
TS_PREFIX = r"^[0-9T:.-]+Z "

SCHEDULED_RE = re.compile(TS_PREFIX + r"classification=scheduled$", re.MULTILINE)
VALID_SELECTION_RE = re.compile(TS_PREFIX + r"selection=\|valid:v3\|", re.MULTILINE)
SUPERSEDED_RE = re.compile(
    TS_PREFIX
    + r"(superseded by [0-9a-f]{40}: main's queued run verifies|superseded main commit: no capability group is dispatched)",
    re.MULTILINE,
)
TESTED_TREE_RE = re.compile(
    TS_PREFIX
    + r"required verification: exact tested tree from PR #[1-9][0-9]* run [1-9][0-9]* accepted$",
    re.MULTILINE,
)
DISPATCH_SOURCE_LINE_RE = re.compile(TS_PREFIX + r"dispatch source: ", re.MULTILINE)
DISPATCH_SOURCE_EXACT_RE = re.compile(
    TS_PREFIX + r"dispatch source: ([0-9a-f]{40}) on main ([0-9a-f]{40})$",
    re.MULTILINE,
)
DRY_RUN_VERIFIED_RE = re.compile(
    TS_PREFIX
    + r"cw-release: verified targets=4 version=v[0-9.]+ runtime_equal=true signed=false$",
    re.MULTILINE,
)
DRY_RUN_SUPERSEDED_RE = re.compile(
    TS_PREFIX
    + r"main is now [0-9a-f]{40}; the queued dry run of [0-9a-f]{40} builds this commit's changes$",
    re.MULTILINE,
)
MAC_WALK_PASS_RE = re.compile(
    TS_PREFIX + r"local-vm: all checks PASS$",
    re.MULTILINE,
)
DEV_SMOKE_RECEIPT_RE = re.compile(
    TS_PREFIX
    + r"Deploy run ([1-9][0-9]*) reported (success|failure|promotion_failure) for source ([0-9a-f]{40}) at deploy commit ([0-9a-f]{40})\.$",
    re.MULTILINE,
)

# Exact job names counted as verifying something in verify-release-tag-receipt.sh.
VERIFICATION_CAPABILITY_JOBS = frozenset(
    {
        "CW release-assets verification",
        "Container contract verification",
        "Policy verification",
        "Contracts verification",
        "Standard verification",
        "Tooling / delivery contract verification",
        "Compile every Rust target",
        "Build test archives",
        "Rust checks",
        "Rust / transport packages",
        "Rust / transport feature graphs",
        "Rust / transport verification",
        "Database verification",
        "Service control-plane verification",
        "Service runtime-plane verification",
    }
)
VERIFICATION_CAPABILITY_PREFIXES = (
    "Rust / transport packages (",
    "Edge / Kind verification (",
)

ACTIVE_STATUSES = frozenset({"running", "waiting", "blocked", "unknown"})


class ForgejoError(RuntimeError):
    """Raised when Forgejo cannot be queried cleanly via `fj`."""


@dataclass(frozen=True)
class ReceiptStatus:
    ok: bool
    state: str  # ok | running | failed | superseded | incomplete | missing
    run_id: int | None
    detail: str


@dataclass(frozen=True)
class DryRunInspection:
    run_id: int
    status: str
    head_sha: str
    verified_commit: str | None
    assembly_ok: bool
    mac_walk_ok: bool


@dataclass(frozen=True)
class DevSmokeInspection:
    run_id: int
    status: str
    head_sha: str
    reported_status: str | None
    source_sha: str | None
    deploy_run_id: str | None


class GitRepo:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._ancestor_cache: dict[tuple[str, str], bool] = {}
        self._exists_cache: dict[str, bool] = {}
        self._dry_run_inputs_cache: dict[str, tuple[list[str], Any] | None] = {}

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def commit_exists(self, sha: str) -> bool:
        if not SHA_RE.match(sha):
            return False
        if sha not in self._exists_cache:
            res = self._run("cat-file", "-e", f"{sha}^{{commit}}")
            self._exists_cache[sha] = res.returncode == 0
        return self._exists_cache[sha]

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        if ancestor == descendant:
            return True
        key = (ancestor, descendant)
        if key not in self._ancestor_cache:
            if not (self.commit_exists(ancestor) and self.commit_exists(descendant)):
                self._ancestor_cache[key] = False
            else:
                res = self._run("merge-base", "--is-ancestor", ancestor, descendant)
                self._ancestor_cache[key] = res.returncode == 0
        return self._ancestor_cache[key]

    def first_parent_commits(self, tip: str, limit: int) -> list[str]:
        res = self._run("rev-list", "--first-parent", f"-n{limit}", tip)
        if res.returncode != 0:
            return []
        return [line.strip() for line in res.stdout.splitlines() if SHA_RE.match(line.strip())]

    def show_file(self, commit: str, rel_path: str) -> str | None:
        res = self._run("show", f"{commit}:{rel_path}")
        if res.returncode != 0 or not res.stdout:
            return None
        return res.stdout

    def _load_dry_run_inputs(self, commit: str) -> tuple[list[str], Any] | None:
        if commit in self._dry_run_inputs_cache:
            return self._dry_run_inputs_cache[commit]

        workflow_text = self.show_file(commit, ".gitea/workflows/cw-release-dry-run.yaml")
        cw_release_text = self.show_file(commit, "scripts/ci/release/cw_release.py")
        if not workflow_text or not cw_release_text:
            self._dry_run_inputs_cache[commit] = None
            return None

        pathspecs: list[str] = []
        in_paths = False
        for line in workflow_text.splitlines():
            if line == "    paths:":
                in_paths = True
                continue
            if in_paths:
                if line.startswith("      - "):
                    pattern = line[8:].strip().strip("'")
                    if pattern:
                        pathspecs.append(f":(glob){pattern}")
                else:
                    break
        if not pathspecs:
            self._dry_run_inputs_cache[commit] = None
            return None

        with tempfile.TemporaryDirectory() as td:
            # Preserve the scripts/ci/release/ nesting depth because cw_release.py
            # resolves REPO_ROOT via Path(__file__).resolve().parents[3].
            mod_path = Path(td) / "scripts/ci/release/cw_release.py"
            mod_path.parent.mkdir(parents=True, exist_ok=True)
            mod_path.write_text(cw_release_text, encoding="utf-8")
            spec = importlib.util.spec_from_file_location(f"tag_cw_release_{commit[:8]}", mod_path)
            if spec is None or spec.loader is None:
                self._dry_run_inputs_cache[commit] = None
                return None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

        source_pathspec = list(getattr(module, "SOURCE_PATHSPEC", []))
        if not source_pathspec or not hasattr(module, "is_excluded_non_cli_source"):
            self._dry_run_inputs_cache[commit] = None
            return None

        result = (pathspecs, module)
        self._dry_run_inputs_cache[commit] = result
        return result

    def dry_run_inputs_unchanged(self, ancestor: str, target: str) -> bool:
        loaded = self._load_dry_run_inputs(target)
        if loaded is None:
            return False
        pathspecs, module = loaded

        res = self._run("diff", "--no-renames", "--name-only", ancestor, target, "--", *pathspecs)
        if res.returncode != 0 or res.stdout.strip():
            return False

        raw_res = subprocess.run(
            [
                "git",
                "-C",
                str(self.root),
                "diff",
                "--no-renames",
                "--name-only",
                "-z",
                ancestor,
                target,
                "--",
                *list(module.SOURCE_PATHSPEC),
            ],
            capture_output=True,
            check=False,
        )
        if raw_res.returncode != 0:
            return False
        for raw in raw_res.stdout.split(b"\0"):
            if not raw:
                continue
            if not module.is_excluded_non_cli_source(raw.decode("utf-8")):
                return False
        return True


class ForgejoClient:
    def __init__(self, repo_root: Path, remote: str, fj_bin: str = "fj") -> None:
        self.repo_root = repo_root
        self.remote = remote
        self.fj_bin = fj_bin
        self._list_cache: dict[tuple[str, str | None, str | None, str | None, int], list[dict[str, Any]]] = {}
        self._view_cache: dict[int, dict[str, Any]] = {}
        self._log_cache: dict[tuple[int, int], str] = {}

    def _exec(self, *args: str) -> str:
        try:
            res = subprocess.run(
                [self.fj_bin, "-C", str(self.repo_root), *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
        except FileNotFoundError as exc:
            raise ForgejoError(
                f"{self.fj_bin} CLI is not installed; install fj to verify release-tag receipts"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise ForgejoError(f"timed out running {self.fj_bin} {' '.join(args)}") from exc
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise ForgejoError(f"{self.fj_bin} {' '.join(args)} failed (exit {res.returncode}): {detail}")
        return res.stdout

    def list_runs(
        self,
        workflow: str,
        *,
        head: str | None = None,
        event: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        key = (workflow, head, event, status, limit)
        if key in self._list_cache:
            return self._list_cache[key]
        args = [
            "actions",
            "runs",
            "list",
            "-R",
            self.remote,
            "-L",
            str(limit),
            "--workflow",
            workflow,
        ]
        if head:
            args.extend(["--head", head])
        if event:
            args.extend(["--event", event])
        if status:
            args.extend(["--status", status])
        args.extend(["--output", "json"])
        raw = self._exec(*args)
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ForgejoError(f"malformed JSON from fj actions runs list ({workflow})") from exc
        if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
            raise ForgejoError(f"unexpected response shape from fj actions runs list ({workflow})")
        runs = [r for r in data["runs"] if isinstance(r, dict) and isinstance(r.get("id"), int) and r["id"] > 0]
        self._list_cache[key] = runs
        return runs

    def view_run(self, run_id: int) -> dict[str, Any]:
        if run_id in self._view_cache:
            return self._view_cache[run_id]
        raw = self._exec("actions", "runs", "view", "-R", self.remote, str(run_id), "--output", "json")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ForgejoError(f"malformed JSON from fj actions runs view {run_id}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("run"), dict) or not isinstance(data.get("jobs"), list):
            raise ForgejoError(f"unexpected response shape from fj actions runs view {run_id}")
        self._view_cache[run_id] = data
        return data

    def job_log(self, run_id: int, job_id: int) -> str:
        key = (run_id, job_id)
        if key in self._log_cache:
            return self._log_cache[key]
        raw = self._exec("actions", "runs", "logs", "-R", self.remote, str(run_id), "--job", str(job_id))
        clean = raw.replace("\r", "")
        self._log_cache[key] = clean
        return clean


def _unique_job(view: dict[str, Any], name: str) -> dict[str, Any] | None:
    matches = [j for j in view["jobs"] if isinstance(j, dict) and j.get("name") == name]
    if len(matches) != 1:
        return None
    return matches[0]


def _job_verified_something(view: dict[str, Any]) -> bool:
    for job in view["jobs"]:
        if not isinstance(job, dict) or job.get("status") != "success":
            continue
        name = job.get("name")
        if not isinstance(name, str):
            continue
        if name in VERIFICATION_CAPABILITY_JOBS or any(
            name.startswith(prefix) for prefix in VERIFICATION_CAPABILITY_PREFIXES
        ):
            return True
    return False


class ReceiptVerifier:
    def __init__(self, git: GitRepo, fj: ForgejoClient) -> None:
        self.git = git
        self.fj = fj
        self._ci_push_runs: list[dict[str, Any]] | None = None
        self._dev_smoke_runs: list[dict[str, Any]] | None = None
        self._dry_runs: list[dict[str, Any]] | None = None
        self._dry_dispatch_runs: list[dict[str, Any]] | None = None
        self._dry_inspections: dict[int, DryRunInspection] = {}
        self._dev_inspections: dict[int, DevSmokeInspection] = {}

    def ci_push_runs(self) -> list[dict[str, Any]]:
        if self._ci_push_runs is None:
            self._ci_push_runs = self.fj.list_runs("ci.yaml", event="push", limit=50)
        return self._ci_push_runs

    def dev_smoke_runs(self) -> list[dict[str, Any]]:
        if self._dev_smoke_runs is None:
            self._dev_smoke_runs = self.fj.list_runs("dev-deployment-smoke-receipt.yaml", limit=30)
        return self._dev_smoke_runs

    def dry_runs(self) -> list[dict[str, Any]]:
        if self._dry_runs is None:
            self._dry_runs = self.fj.list_runs("cw-release-dry-run.yaml", limit=15)
        return self._dry_runs

    def dry_dispatch_runs(self) -> list[dict[str, Any]]:
        if self._dry_dispatch_runs is None:
            self._dry_dispatch_runs = self.fj.list_runs(
                "cw-release-dry-run.yaml", event="workflow_dispatch", limit=10
            )
        return self._dry_dispatch_runs

    def check_ci(self, commit: str, *, allow_head_fallback: bool = True) -> ReceiptStatus:
        candidates = [
            r
            for r in self.ci_push_runs()
            if r.get("head_sha") == commit
            and r.get("workflow") == "ci.yaml"
            and r.get("event") == "push"
            and r.get("ref") == "main"
        ]
        if not candidates and allow_head_fallback:
            extra = self.fj.list_runs("ci.yaml", head=commit, event="push", limit=20)
            candidates = [
                r
                for r in extra
                if r.get("head_sha") == commit
                and r.get("workflow") == "ci.yaml"
                and r.get("event") == "push"
                and r.get("ref") == "main"
            ]
        candidates.sort(key=lambda r: r["id"], reverse=True)

        for run in candidates:
            run_id = run["id"]
            run_status = str(run.get("status") or "")
            view = self.fj.view_run(run_id)
            sel_job = _unique_job(view, "Verification selection")
            sel_log = ""
            if sel_job is not None and isinstance(sel_job.get("id"), int) and sel_job.get("status") == "success":
                try:
                    sel_log = self.fj.job_log(run_id, sel_job["id"])
                except ForgejoError:
                    sel_log = ""
            if sel_log and SCHEDULED_RE.search(sel_log):
                continue

            if run_status in ACTIVE_STATUSES:
                return ReceiptStatus(False, "running", run_id, f"run {run_id} is {run_status}")
            if run_status != "success":
                return ReceiptStatus(False, "failed", run_id, f"run {run_id} status={run_status}")

            req_job = _unique_job(view, "Required verification")
            if req_job is None or req_job.get("status") != "success":
                return ReceiptStatus(
                    False,
                    "failed",
                    run_id,
                    f"run {run_id} did not pass Required verification",
                )
            if not sel_log or not VALID_SELECTION_RE.search(sel_log):
                return ReceiptStatus(
                    False,
                    "incomplete",
                    run_id,
                    f"run {run_id} missing Verification selection receipt",
                )
            if SUPERSEDED_RE.search(sel_log):
                return ReceiptStatus(
                    False,
                    "superseded",
                    run_id,
                    f"run {run_id} was superseded (exact-main-ci-superseded)",
                )
            if not _job_verified_something(view):
                req_log = ""
                if isinstance(req_job.get("id"), int):
                    try:
                        req_log = self.fj.job_log(run_id, req_job["id"])
                    except ForgejoError:
                        req_log = ""
                if not TESTED_TREE_RE.search(req_log):
                    return ReceiptStatus(
                        False,
                        "incomplete",
                        run_id,
                        f"run {run_id} verified nothing (exact-main-ci-verified-nothing)",
                    )
            return ReceiptStatus(True, "ok", run_id, f"run {run_id}")

        return ReceiptStatus(False, "missing", None, "no main push ci.yaml run found")

    def _inspect_dev_smoke(self, run: dict[str, Any]) -> DevSmokeInspection:
        run_id = run["id"]
        if run_id in self._dev_inspections:
            return self._dev_inspections[run_id]
        status = str(run.get("status") or "")
        head_sha = str(run.get("head_sha") or "")
        reported_status: str | None = None
        source_sha: str | None = None
        deploy_run_id: str | None = None

        if status not in ACTIVE_STATUSES:
            view = self.fj.view_run(run_id)
            job = _unique_job(view, "Record deploy-owned dev smoke result")
            if job is not None and isinstance(job.get("id"), int):
                try:
                    log = self.fj.job_log(run_id, job["id"])
                except ForgejoError:
                    log = ""
                match = DEV_SMOKE_RECEIPT_RE.search(log)
                if match:
                    deploy_run_id, reported_status, source_sha, _ = match.groups()

        insp = DevSmokeInspection(
            run_id=run_id,
            status=status,
            head_sha=head_sha,
            reported_status=reported_status,
            source_sha=source_sha,
            deploy_run_id=deploy_run_id,
        )
        self._dev_inspections[run_id] = insp
        return insp

    def check_dev_smoke(self, commit: str) -> ReceiptStatus:
        main_runs = [
            r
            for r in self.dev_smoke_runs()
            if r.get("workflow") == "dev-deployment-smoke-receipt.yaml" and r.get("ref") == "main"
        ]
        # Prefer exact head_sha matches first to avoid reading unrelated logs.
        exact_head = sorted(
            [r for r in main_runs if r.get("head_sha") == commit],
            key=lambda r: r["id"],
            reverse=True,
        )
        other_runs = sorted(
            [r for r in main_runs if r.get("head_sha") != commit],
            key=lambda r: r["id"],
            reverse=True,
        )

        running_run_id: int | None = None
        failed_insp: DevSmokeInspection | None = None

        for run in [*exact_head, *other_runs]:
            head_sha = str(run.get("head_sha") or "")
            # A receipt dispatched while main stood strictly before `commit`
            # cannot have promoted `commit`.
            if head_sha != commit and SHA_RE.match(head_sha) and self.git.commit_exists(head_sha):
                if self.git.is_ancestor(head_sha, commit):
                    continue
            status = str(run.get("status") or "")
            if status in ACTIVE_STATUSES:
                if head_sha == commit and running_run_id is None:
                    running_run_id = run["id"]
                continue
            insp = self._inspect_dev_smoke(run)
            if insp.source_sha != commit:
                continue
            if insp.status == "success" and insp.reported_status == "success":
                return ReceiptStatus(
                    True,
                    "ok",
                    insp.run_id,
                    f"run {insp.run_id} (deploy run {insp.deploy_run_id})",
                )
            if failed_insp is None:
                failed_insp = insp

        if running_run_id is not None:
            return ReceiptStatus(
                False,
                "running",
                running_run_id,
                f"run {running_run_id} is still running",
            )
        if failed_insp is not None:
            return ReceiptStatus(
                False,
                "failed",
                failed_insp.run_id,
                f"run {failed_insp.run_id} reported {failed_insp.reported_status or failed_insp.status}",
            )
        return ReceiptStatus(
            False,
            "missing",
            None,
            "no green dev-deployment-smoke-receipt.yaml run for this commit",
        )

    def _inspect_dry_run(self, run: dict[str, Any]) -> DryRunInspection:
        run_id = run["id"]
        if run_id in self._dry_inspections:
            return self._dry_inspections[run_id]

        status = str(run.get("status") or "")
        head_sha = str(run.get("head_sha") or "")
        view = self.fj.view_run(run_id)

        assemble_job = _unique_job(view, "Assemble and verify the unsigned four-target delivery")
        walk_job = _unique_job(view, "Walk a local VM on the Mac")
        assemble_succeeded = (
            status == "success"
            and assemble_job is not None
            and assemble_job.get("status") == "success"
            and isinstance(assemble_job.get("id"), int)
        )

        # Skip log fetches completely for deferred/skipped runs where assembly
        # never succeeded (unless the run is still active and needs dispatch-source).
        # Also skip assembly/walk logs when the Mac walk itself did not succeed
        # unless we need to report exact-commit-dry-run-mac-walk-not-walked.
        walk_succeeded = (
            walk_job is not None
            and walk_job.get("status") == "success"
            and isinstance(walk_job.get("id"), int)
        )
        verified_commit: str | None = None
        if assemble_succeeded or status in ACTIVE_STATUSES:
            refuse_job = _unique_job(view, "Refuse anything but protected main")
            if refuse_job is not None and isinstance(refuse_job.get("id"), int) and refuse_job.get("status") == "success":
                try:
                    refuse_log = self.fj.job_log(run_id, refuse_job["id"])
                except ForgejoError:
                    refuse_log = ""
                dispatch_lines = DISPATCH_SOURCE_LINE_RE.findall(refuse_log)
                if len(dispatch_lines) == 0 and SHA_RE.match(head_sha):
                    verified_commit = head_sha
                elif len(dispatch_lines) == 1:
                    m = DISPATCH_SOURCE_EXACT_RE.search(refuse_log)
                    if m and m.group(2) == head_sha:
                        verified_commit = m.group(1)

        assembly_ok = False
        if assemble_succeeded and assemble_job is not None:
            try:
                assemble_log = self.fj.job_log(run_id, assemble_job["id"])
            except ForgejoError:
                assemble_log = ""
            if DRY_RUN_VERIFIED_RE.search(assemble_log) and not DRY_RUN_SUPERSEDED_RE.search(assemble_log):
                assembly_ok = True

        mac_walk_ok = False
        if assembly_ok and walk_succeeded and walk_job is not None:
            try:
                walk_log = self.fj.job_log(run_id, walk_job["id"])
            except ForgejoError:
                walk_log = ""
            if MAC_WALK_PASS_RE.search(walk_log):
                mac_walk_ok = True

        insp = DryRunInspection(
            run_id=run_id,
            status=status,
            head_sha=head_sha,
            verified_commit=verified_commit,
            assembly_ok=assembly_ok,
            mac_walk_ok=mac_walk_ok,
        )
        self._dry_inspections[run_id] = insp
        return insp

    def check_dry_run(self, commit: str, *, allow_head_fallback: bool = True) -> ReceiptStatus:
        by_id: dict[int, dict[str, Any]] = {}
        for r in [*self.dry_runs(), *self.dry_dispatch_runs()]:
            if r.get("workflow") == "cw-release-dry-run.yaml" and r.get("ref") == "main":
                by_id[r["id"]] = r
        if allow_head_fallback and not any(r.get("head_sha") == commit for r in by_id.values()):
            for r in self.fj.list_runs("cw-release-dry-run.yaml", head=commit, limit=20):
                if r.get("workflow") == "cw-release-dry-run.yaml" and r.get("ref") == "main":
                    by_id[r["id"]] = r

        all_runs = sorted(by_id.values(), key=lambda r: r["id"], reverse=True)
        running_run_id: int | None = None
        mac_walk_missing_run: int | None = None

        # Phase A: exact commit (push/schedule on commit, or workflow_dispatch on main >= commit).
        for run in all_runs:
            head_sha = str(run.get("head_sha") or "")
            is_exact_head = head_sha == commit
            is_descendant_dispatch = (
                not is_exact_head
                and run.get("event") in ("workflow_dispatch", "")
                and SHA_RE.match(head_sha)
                and self.git.is_ancestor(commit, head_sha)
            )
            if not (is_exact_head or is_descendant_dispatch):
                continue

            status = str(run.get("status") or "")
            if status in ACTIVE_STATUSES:
                if is_exact_head and running_run_id is None:
                    running_run_id = run["id"]
                elif is_descendant_dispatch and running_run_id is None:
                    insp = self._inspect_dry_run(run)
                    if insp.verified_commit == commit:
                        running_run_id = run["id"]
                continue
            if status != "success":
                continue

            insp = self._inspect_dry_run(run)
            if insp.verified_commit != commit:
                continue
            if not insp.assembly_ok:
                continue
            if insp.mac_walk_ok:
                return ReceiptStatus(True, "ok", insp.run_id, f"run {insp.run_id}")
            if mac_walk_missing_run is None:
                mac_walk_missing_run = insp.run_id

        # Phase B: unchanged CLI/runtime inputs since a verified ancestor on main.
        # Check non-push runs (workflow_dispatch/schedule) first: push-triggered
        # dry runs skip the Mac local VM walk, so prioritizing non-push runs
        # finds a Mac-walked ancestor in 1-2 API calls instead of scanning push runs.
        phase_b_runs = sorted(
            (r for r in all_runs if r.get("status") == "success"),
            key=lambda r: (0 if r.get("event") != "push" else 1, -r["id"]),
        )
        for run in phase_b_runs:
            head_sha = str(run.get("head_sha") or "")
            # A push run verifies its own head_sha, so check ancestor and
            # unchanged inputs locally before making any Forgejo view call.
            if run.get("event") == "push":
                if (
                    head_sha == commit
                    or not self.git.is_ancestor(head_sha, commit)
                    or not self.git.dry_run_inputs_unchanged(head_sha, commit)
                ):
                    continue
            insp = self._inspect_dry_run(run)
            if not (insp.assembly_ok and insp.mac_walk_ok):
                continue
            ancestor = insp.verified_commit
            if not ancestor or ancestor == commit:
                continue
            if not self.git.is_ancestor(ancestor, commit):
                continue
            if self.git.dry_run_inputs_unchanged(ancestor, commit):
                return ReceiptStatus(
                    True,
                    "ok",
                    insp.run_id,
                    f"run {insp.run_id} (unchanged CLI/runtime inputs since {ancestor[:12]})",
                )

        if running_run_id is not None:
            return ReceiptStatus(
                False,
                "running",
                running_run_id,
                f"run {running_run_id} is still running",
            )
        if mac_walk_missing_run is not None:
            return ReceiptStatus(
                False,
                "incomplete",
                mac_walk_missing_run,
                f"exact-commit-dry-run-mac-walk-not-walked (run {mac_walk_missing_run} did not pass Mac local VM walk)",
            )
        return ReceiptStatus(False, "missing", None, "exact-commit-dry-run-not-verified")

    def find_newest_green_main_commit(
        self,
        *,
        main_sha: str,
        exclude_commit: str,
        max_commits: int,
        workspace_pin_tool: Path | None,
        support_pair_tool: Path | None,
        require_dry_run: bool = True,
    ) -> str | None:
        green_ci_heads = {
            str(r.get("head_sha"))
            for r in self.ci_push_runs()
            if r.get("workflow") == "ci.yaml"
            and r.get("event") == "push"
            and r.get("ref") == "main"
            and r.get("status") == "success"
            and isinstance(r.get("head_sha"), str)
        }
        for candidate in self.git.first_parent_commits(main_sha, max_commits):
            if candidate == exclude_commit:
                continue
            if candidate not in green_ci_heads:
                continue
            # Check dry run first when required: it is the rarest receipt and
            # its run list is already cached from checking the tagged commit,
            # avoiding wasted ci.yaml and dev-smoke log fetches on commits that
            # lack a Mac walk.
            if require_dry_run and not self.check_dry_run(candidate, allow_head_fallback=False).ok:
                continue
            if not self.check_dev_smoke(candidate).ok:
                continue
            if not self.check_ci(candidate, allow_head_fallback=False).ok:
                continue
            if workspace_pin_tool is not None and workspace_pin_tool.is_file():
                pin_res = subprocess.run(
                    [sys.executable, str(workspace_pin_tool), "check", "--release", "--commit", candidate],
                    cwd=str(self.git.root),
                    capture_output=True,
                    check=False,
                )
                if pin_res.returncode != 0:
                    continue
            if support_pair_tool is not None and support_pair_tool.is_file():
                pair_res = subprocess.run(
                    [str(support_pair_tool), candidate],
                    cwd=str(self.git.root),
                    capture_output=True,
                    check=False,
                )
                if pair_res.returncode != 0:
                    continue
            return candidate
        return None


def _status_tag(status: ReceiptStatus) -> str:
    return {
        "ok": "OK",
        "running": "RUNNING",
        "failed": "FAILED",
        "superseded": "SUPERSEDED",
        "incomplete": "INCOMPLETE",
        "missing": "MISSING",
    }.get(status.state, status.state.upper())


def main(argv: list[str] | None = None) -> int:
    default_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="Verify Forgejo release-tag receipts before push.")
    parser.add_argument("--commit", required=True, help="40-char commit SHA the release tag peels to")
    parser.add_argument("--main", required=True, dest="main_sha", help="40-char remote main HEAD SHA")
    parser.add_argument("--remote", default="origin", help="Git remote name for fj -R (default: origin)")
    parser.add_argument("--repo-root", type=Path, default=default_root, help="Repository root path")
    parser.add_argument(
        "--workspace-pin-tool",
        type=Path,
        default=None,
        help="Path to workspace-image-pin.py (for validating suggested fallback commits)",
    )
    parser.add_argument(
        "--support-pair-tool",
        type=Path,
        default=None,
        help="Path to verify-release-support-pair.sh (for validating suggested fallback commits)",
    )
    parser.add_argument(
        "--max-main-commits",
        type=int,
        default=30,
        help="Maximum recent first-parent main commits to scan for a green fallback (default: 30)",
    )
    parser.add_argument(
        "--server-only",
        action="store_true",
        help="Check server release receipts only (ci.yaml + dev-deployment-smoke-receipt.yaml; defer cw-release-dry-run.yaml to cli-release.yaml)",
    )
    args = parser.parse_args(argv)

    if not SHA_RE.match(args.commit):
        print(f"preflight: invalid --commit SHA: {args.commit}", file=sys.stderr)
        return 2
    if not SHA_RE.match(args.main_sha):
        print(f"preflight: invalid --main SHA: {args.main_sha}", file=sys.stderr)
        return 2

    repo_root = args.repo_root.resolve()
    workspace_pin_tool = (
        args.workspace_pin_tool
        if args.workspace_pin_tool is not None
        else repo_root / "scripts/ci/images/workspace-image-pin.py"
    )
    support_pair_tool = (
        args.support_pair_tool
        if args.support_pair_tool is not None
        else repo_root / "scripts/ci/release/verify-release-support-pair.sh"
    )

    git = GitRepo(repo_root)
    fj = ForgejoClient(repo_root, args.remote, fj_bin=os.environ.get("PREFLIGHT_FJ_BIN", "fj"))
    verifier = ReceiptVerifier(git, fj)

    try:
        ci_status = verifier.check_ci(args.commit)
        dev_status = verifier.check_dev_smoke(args.commit)
        dry_status = None if args.server_only else verifier.check_dry_run(args.commit)
    except ForgejoError as exc:
        print(f"preflight: cannot verify Forgejo release-tag receipts: {exc}", file=sys.stderr)
        return 1

    if args.server_only:
        if ci_status.ok and dev_status.ok:
            print(
                f"release-tag receipts: OK (server-only) for {args.commit[:12]} "
                f"(ci.yaml: {ci_status.detail}; "
                f"dev-deployment-smoke-receipt.yaml: {dev_status.detail}; "
                "cw-release-dry-run.yaml: deferred to cli-release.yaml)"
            )
            return 0
    elif ci_status.ok and dev_status.ok and dry_status is not None and dry_status.ok:
        print(
            f"release-tag receipts: OK for {args.commit[:12]} "
            f"(ci.yaml: {ci_status.detail}; "
            f"dev-deployment-smoke-receipt.yaml: {dev_status.detail}; "
            f"cw-release-dry-run.yaml: {dry_status.detail})"
        )
        return 0

    print(
        f"preflight: release tag commit {args.commit} is missing required Forgejo receipts "
        f"that deploy-prod.yaml requires:",
        file=sys.stderr,
    )
    reported: list[tuple[str, ReceiptStatus]] = [
        ("ci.yaml", ci_status),
        ("dev-deployment-smoke-receipt.yaml", dev_status),
    ]
    if dry_status is not None:
        reported.append(("cw-release-dry-run.yaml", dry_status))
    for name, st in reported:
        print(f"  [{_status_tag(st):10s}] {name}: {st.detail}", file=sys.stderr)

    try:
        green_sha = verifier.find_newest_green_main_commit(
            main_sha=args.main_sha,
            exclude_commit=args.commit,
            max_commits=args.max_main_commits,
            workspace_pin_tool=workspace_pin_tool,
            support_pair_tool=support_pair_tool,
            require_dry_run=not args.server_only,
        )
    except ForgejoError:
        green_sha = None

    if green_sha:
        print(
            f"preflight: newest main commit with all required receipts green: {green_sha}",
            file=sys.stderr,
        )
        print(
            f"preflight: tag {green_sha} instead, or wait for / dispatch the missing workflow(s) for {args.commit}",
            file=sys.stderr,
        )
    else:
        print(
            f"preflight: no commit in the latest {args.max_main_commits} commits on main has all required receipts green",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
