#!/usr/bin/env python3
"""Plan and prepare recovery for a failed Dev acceptance delivery (#6173).

Implements the Codewire side of #6173 Part (b):
- A failed delivery covering exactly one commit on canonical first-parent main
  (`N == 1`) is reverted automatically (one commit only; never a range).
- A failed delivery covering a range of `2 <= N <= 8` commits is bisected by
  selecting the exact midpoint commit (`commits[(N - 1) // 2]`), converging in
  at most `ceil(log2(N))` rounds until one culprit commit remains.
- A range of `N > 8` commits, a midpoint that fails to build, or a conflicting
  revert is handed off to the orchestrator (`action: "manual"`). A range is
  never reverted whole.

Boundary classification reuses `.forgejo/merge-queue-boundary` from main
(fail-closed, matching `scripts/checks/repo_policy/merge_queue_boundary.py` and
the merge queue) so callers know whether a single-commit revert still requires
a `cw-review` approval under #6173 Part (a).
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

CHECKS_DIR = Path(__file__).resolve().parents[2] / "checks"
if str(CHECKS_DIR) not in sys.path:
    sys.path.insert(0, str(CHECKS_DIR))

from repo_policy.merge_queue_boundary import LIST as BOUNDARY_LIST_PATH, parse_list

OBJECT_ID = re.compile(r"^[0-9a-f]{40}$")
RUN_ID = re.compile(r"^[1-9][0-9]*$")
DEFAULT_MAX_BISECT = 8
AUTHOR_NAME = "Noel Jackson"
AUTHOR_EMAIL = "n@noeljackson.com"


class DeliveryFailureError(ValueError):
    """The closed Dev delivery failure contract was violated."""


def validate_object_id(value: str, label: str) -> str:
    if not OBJECT_ID.fullmatch(value) or value == "0" * 40:
        raise DeliveryFailureError(
            f"{label} must be one exact non-zero lowercase object ID"
        )
    return value


def validate_run_id(value: str) -> str:
    if not RUN_ID.fullmatch(value):
        raise DeliveryFailureError("smoke run ID must be a positive integer")
    return value


def git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise DeliveryFailureError(f"git {' '.join(args)} failed: {detail}")
    return result


def resolve_range(repo: Path, last_accepted: str, failed: str) -> list[dict[str, str]]:
    """Return ordered first-parent commits in `last_accepted..failed`."""
    last_accepted = validate_object_id(last_accepted, "last accepted source SHA")
    failed = validate_object_id(failed, "failed source SHA")
    if last_accepted == failed:
        raise DeliveryFailureError("last accepted and failed source SHAs are identical")

    shallow = git(repo, "rev-parse", "--is-shallow-repository").stdout.strip()
    if shallow != "false":
        raise DeliveryFailureError("cannot plan Dev recovery from a shallow repository")

    for sha, label in ((last_accepted, "last accepted source"), (failed, "failed source")):
        verify = git(repo, "rev-parse", "--quiet", "--verify", f"{sha}^{{commit}}", check=False)
        if verify.returncode != 0 or verify.stdout.strip() != sha:
            raise DeliveryFailureError(f"{label} {sha} is not a commit in {repo}")

    ancestor = git(repo, "merge-base", "--is-ancestor", last_accepted, failed, check=False)
    if ancestor.returncode != 0:
        raise DeliveryFailureError(
            f"last accepted source {last_accepted} is not an ancestor of failed source {failed}"
        )

    rev_list = git(
        repo,
        "rev-list",
        "--first-parent",
        "--reverse",
        f"{last_accepted}..{failed}",
    ).stdout.splitlines()
    if not rev_list:
        raise DeliveryFailureError(
            f"no first-parent commits found between {last_accepted} and {failed}"
        )

    first_parent = git(repo, "rev-parse", f"{rev_list[0]}^1", check=False)
    if first_parent.returncode != 0 or first_parent.stdout.strip() != last_accepted:
        raise DeliveryFailureError(
            f"last accepted source {last_accepted} is not on the first-parent lineage of {failed}"
        )

    commits: list[dict[str, str]] = []
    for sha in rev_list:
        subject = git(repo, "log", "-1", "--format=%s", sha).stdout.strip()
        commits.append({"sha": sha, "subject": subject})
    return commits


def classify_commit_boundary(
    repo: Path,
    commit_sha: str,
    boundary_ref: str = "HEAD",
) -> list[dict[str, str]]:
    """Classify changed paths of `commit_sha` against main's boundary list.

    Fail closed: a missing, empty, or invalid list classifies as boundary.
    Matches the merge queue's rules (`--no-renames`, symlinks, submodules, and
    mode changes on existing files are boundary anywhere).
    """
    show = git(repo, "show", f"{boundary_ref}:{BOUNDARY_LIST_PATH}", check=False)
    if show.returncode != 0:
        return [
            {
                "boundary": "unknown",
                "reason": f"{boundary_ref} has no {BOUNDARY_LIST_PATH}",
            }
        ]
    lines, failures = parse_list(show.stdout)
    if failures or not lines:
        why = failures[0] if failures else f"{BOUNDARY_LIST_PATH} names no path"
        return [{"boundary": "unknown", "reason": why}]

    diff = git(
        repo,
        "diff-tree",
        "--root",
        "--no-commit-id",
        "--no-renames",
        "-r",
        "--raw",
        "-z",
        commit_sha,
    )
    tokens = diff.stdout.split("\0")
    matches: list[dict[str, str]] = []
    index = 0
    while index < len(tokens):
        meta = tokens[index]
        index += 1
        if not meta:
            continue
        if index >= len(tokens):
            return [{"boundary": "unknown", "reason": "malformed git diff-tree output"}]
        path = tokens[index]
        index += 1
        if not meta.startswith(":"):
            return [{"boundary": "unknown", "reason": "unexpected git diff-tree header"}]
        fields = meta[1:].split()
        if len(fields) < 5:
            return [{"boundary": "unknown", "reason": "truncated git diff-tree entry"}]
        old_mode, new_mode = fields[0], fields[1]
        if "120000" in (old_mode, new_mode):
            matches.append({"boundary": "unusual", "reason": f"symlink: {path}"})
            continue
        if "160000" in (old_mode, new_mode):
            matches.append({"boundary": "unusual", "reason": f"submodule: {path}"})
            continue
        if old_mode != "000000" and new_mode != "000000" and old_mode != new_mode:
            matches.append(
                {
                    "boundary": "unusual",
                    "reason": f"mode change ({old_mode}->{new_mode}): {path}",
                }
            )
            continue
        for heading, _, regex in lines:
            if regex.match(path):
                matches.append({"boundary": heading, "reason": path})
                break
    return matches


def sanitize_subject(subject: str) -> str:
    clean = " ".join(subject.replace("\r", " ").replace("\n", " ").split())
    clean = clean.replace("Reviewed-on:", "Reviewed_on:")
    return clean or "failed Dev commit"


def revert_pr_title(subject: str, smoke_run_id: str) -> str:
    return f"revert: {sanitize_subject(subject)} (Dev acceptance failed, run {smoke_run_id})"


def plan_failure(
    repo: Path,
    last_accepted: str,
    failed: str,
    smoke_run_id: str,
    failing_checks: list[str],
    max_bisect: int = DEFAULT_MAX_BISECT,
    boundary_ref: str = "HEAD",
) -> dict[str, Any]:
    smoke_run_id = validate_run_id(smoke_run_id)
    if max_bisect < 1:
        raise DeliveryFailureError("max_bisect must be at least 1")
    commits = resolve_range(repo, last_accepted, failed)
    count = len(commits)
    base: dict[str, Any] = {
        "schemaVersion": 1,
        "last_accepted_source_sha": last_accepted,
        "failed_source_sha": failed,
        "smoke_run_id": smoke_run_id,
        "failing_checks": list(failing_checks),
        "commit_count": count,
        "commits": commits,
    }
    if count == 1:
        target = commits[0]
        boundary_matches = classify_commit_boundary(repo, target["sha"], boundary_ref)
        base.update(
            {
                "action": "revert",
                "target_sha": target["sha"],
                "target_subject": target["subject"],
                "pr_title": revert_pr_title(target["subject"], smoke_run_id),
                "needs_review": len(boundary_matches) > 0,
                "boundary_matches": boundary_matches,
                "reason": "single-commit delivery failed Dev acceptance; automatic revert applies",
            }
        )
        return base

    if count <= max_bisect:
        midpoint_index = (count - 1) // 2
        midpoint = commits[midpoint_index]
        base.update(
            {
                "action": "bisect",
                "midpoint_index": midpoint_index,
                "midpoint_sha": midpoint["sha"],
                "midpoint_subject": midpoint["subject"],
                "max_remaining_rounds": math.ceil(math.log2(count)),
                "reason": (
                    f"range of {count} commits (<= {max_bisect}) failed Dev acceptance; "
                    f"bisect at midpoint {midpoint['sha'][:10]} (never revert a range whole)"
                ),
            }
        )
        return base

    base.update(
        {
            "action": "manual",
            "reason": (
                f"range of {count} commits exceeds automatic bisect limit {max_bisect}; "
                "hand off to orchestrator for triage by hand (never revert a range whole)"
            ),
        }
    )
    return base


def advance_bisect(
    repo: Path,
    last_accepted: str,
    failed: str,
    probe: str,
    probe_result: str,
    smoke_run_id: str,
    failing_checks: list[str],
    max_bisect: int = DEFAULT_MAX_BISECT,
    boundary_ref: str = "HEAD",
) -> dict[str, Any]:
    probe = validate_object_id(probe, "probe source SHA")
    smoke_run_id = validate_run_id(smoke_run_id)
    commits = resolve_range(repo, last_accepted, failed)
    shas = [entry["sha"] for entry in commits]
    if probe not in shas[:-1]:
        raise DeliveryFailureError(
            f"probe {probe} is not strictly inside the bisect range {last_accepted}..{failed}"
        )
    if probe_result == "build_failed":
        return {
            "schemaVersion": 1,
            "action": "manual",
            "last_accepted_source_sha": last_accepted,
            "failed_source_sha": failed,
            "probe_sha": probe,
            "probe_result": probe_result,
            "smoke_run_id": smoke_run_id,
            "failing_checks": list(failing_checks),
            "commit_count": len(commits),
            "commits": commits,
            "reason": (
                f"bisect midpoint {probe[:10]} failed to build; "
                "hand off to orchestrator for triage by hand"
            ),
        }
    if probe_result == "good":
        return plan_failure(
            repo,
            probe,
            failed,
            smoke_run_id,
            failing_checks,
            max_bisect=max_bisect,
            boundary_ref=boundary_ref,
        )
    if probe_result == "bad":
        return plan_failure(
            repo,
            last_accepted,
            probe,
            smoke_run_id,
            failing_checks,
            max_bisect=max_bisect,
            boundary_ref=boundary_ref,
        )
    raise DeliveryFailureError(
        f"probe result must be good, bad, or build_failed (got {probe_result!r})"
    )


def prepare_revert(
    repo: Path,
    worktree: Path,
    last_accepted: str,
    failed: str,
    smoke_run_id: str,
    failing_checks: list[str],
    base_ref: str = "HEAD",
    branch: str | None = None,
    boundary_ref: str = "HEAD",
) -> dict[str, Any]:
    plan = plan_failure(
        repo,
        last_accepted,
        failed,
        smoke_run_id,
        failing_checks,
        boundary_ref=boundary_ref,
    )
    if plan["action"] != "revert":
        raise DeliveryFailureError(
            f"prepare-revert refuses range of {plan['commit_count']} commits "
            f"(action={plan['action']}); never revert a range whole"
        )

    status = git(worktree, "status", "--porcelain=v1", "--untracked-files=all").stdout.strip()
    if status:
        raise DeliveryFailureError(f"revert worktree {worktree} is not clean")

    target_sha = plan["target_sha"]
    branch_name = branch or f"revert/dev-smoke-{smoke_run_id}-{target_sha[:10]}"
    git(worktree, "checkout", "--quiet", "-b", branch_name, base_ref)

    revert_proc = git(
        worktree,
        "-c",
        f"user.name={AUTHOR_NAME}",
        "-c",
        f"user.email={AUTHOR_EMAIL}",
        "-c",
        "commit.gpgsign=false",
        "revert",
        "--no-edit",
        target_sha,
        check=False,
    )
    if revert_proc.returncode != 0:
        git(worktree, "revert", "--abort", check=False)
        plan["action"] = "manual"
        plan["branch"] = branch_name
        plan["reason"] = (
            f"automatic git revert of {target_sha[:10]} conflicted; "
            "aborted cleanly and handed off to orchestrator"
        )
        return plan

    revert_sha = git(worktree, "rev-parse", "HEAD").stdout.strip()
    checks_text = ", ".join(failing_checks) if failing_checks else "unspecified"
    review_note = (
        f"Touches boundary path ({plan['boundary_matches'][0]['boundary']}: "
        f"{plan['boundary_matches'][0]['reason']}); requires cw-review approval."
        if plan["needs_review"]
        else "No boundary path touched; eligible for plain merge-queue path."
    )
    pr_body = (
        f"Automatic single-commit revert for Dev acceptance failure (deploy run {smoke_run_id}).\n\n"
        f"- Reverted commit: `{target_sha}` ({plan['target_subject']})\n"
        f"- Last accepted source: `{last_accepted}`\n"
        f"- Failing checks: {checks_text}\n"
        f"- Merge-queue review: {review_note}\n"
    )
    plan.update(
        {
            "action": "revert_prepared",
            "branch": branch_name,
            "revert_sha": revert_sha,
            "pr_body": pr_body,
        }
    )
    return plan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Plan and prepare recovery for a failed Dev acceptance delivery (#6173)"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_common(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--repo", type=Path, default=Path("."))
        sub.add_argument("--last-accepted", required=True)
        sub.add_argument("--failed", required=True)
        sub.add_argument("--smoke-run", required=True)
        sub.add_argument("--failing-check", action="append", default=[])
        sub.add_argument("--max-bisect", type=int, default=DEFAULT_MAX_BISECT)
        sub.add_argument("--boundary-ref", default="HEAD")
        sub.add_argument("--json", action="store_true")

    add_common(subparsers.add_parser("plan"))

    adv = subparsers.add_parser("advance")
    add_common(adv)
    adv.add_argument("--probe", required=True)
    adv.add_argument("--probe-result", required=True, choices=["good", "bad", "build_failed"])

    prep = subparsers.add_parser("prepare-revert")
    add_common(prep)
    prep.add_argument("--worktree", type=Path, required=True)
    prep.add_argument("--base-ref", default="HEAD")
    prep.add_argument("--branch")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "plan":
            result = plan_failure(
                args.repo,
                args.last_accepted,
                args.failed,
                args.smoke_run,
                args.failing_check,
                max_bisect=args.max_bisect,
                boundary_ref=args.boundary_ref,
            )
        elif args.command == "advance":
            result = advance_bisect(
                args.repo,
                args.last_accepted,
                args.failed,
                args.probe,
                args.probe_result,
                args.smoke_run,
                args.failing_check,
                max_bisect=args.max_bisect,
                boundary_ref=args.boundary_ref,
            )
        else:
            result = prepare_revert(
                args.repo,
                args.worktree,
                args.last_accepted,
                args.failed,
                args.smoke_run,
                args.failing_check,
                base_ref=args.base_ref,
                branch=args.branch,
                boundary_ref=args.boundary_ref,
            )
    except DeliveryFailureError as error:
        print(f"[dev-delivery-failure] ERROR: {error}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"action={result['action']} commits={result['commit_count']}: {result['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
