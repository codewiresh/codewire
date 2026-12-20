#!/usr/bin/env python3
"""Trigger support-images.yaml's cw-egress pin proposal right after signing.

Dev delivery's `sign-egress-image` job runs this after publishing the verified
`fp-<fingerprint>` tag. `propose-egress-image-pin` lives in `support-images.yaml`
so OpenBao's `codewire-source-workspace-pin-propose` role stays bound solely to
`support-images.yaml` on push to `main` (zero trust widening).

When `support-images.yaml`'s push run for this commit already finished
`Propose the signed cw-egress image pin` before signing completed, this reruns
that exact job with the job token; a rerun keeps the push event, actor and
workflow_ref that OpenBao requires. Best-effort: any Forgejo API failure logs a
warning and exits 0 so signing and the fingerprint tag are never failed.
"""

from __future__ import annotations

import importlib.util
import os
import re
import sys
import time
from pathlib import Path
from types import ModuleType
from typing import Callable

HERE = Path(__file__).resolve().parent
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SUPPORT_WORKFLOW = "support-images.yaml"
PROPOSE_JOB = "Propose the signed cw-egress image pin"
# propose-egress-image-pin.sh prints one of these when it already saw a signed
# image and reconciled the pin (no rerun needed).
ALREADY_HANDLED = (
    "egress image pin: opened proposal #",
    "egress image pin: updated the open proposal on ",
    "egress image pin: main already pins ",
    "egress image pin: the open proposal already pins ",
    "egress image pin: main has moved past ",
)
DEFAULT_WAIT_SECONDS = 120
DEFAULT_POLL_SECONDS = 10


def load_verdicts() -> ModuleType:
    path = HERE.parent / "plan" / "main-ci-verdict.py"
    spec = importlib.util.spec_from_file_location("codewire_ci_egress_pin_verdict", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


verdicts = load_verdicts()


def trigger(
    api,
    sha: str,
    *,
    wait_seconds: float = DEFAULT_WAIT_SECONDS,
    poll_seconds: float = DEFAULT_POLL_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    log: Callable[[str], None] = print,
) -> int:
    """Rerun support-images.yaml's egress pin proposal job if it finished early."""
    try:
        runs = verdicts.main_push_runs(api, SUPPORT_WORKFLOW, sha)
        if not runs:
            log(f"no {SUPPORT_WORKFLOW} push run for {sha}; next main push will propose the cw-egress pin")
            return 0
        run_id = max(run["id"] for run in runs)
        deadline = clock() + wait_seconds
        refused = False
        while True:
            jobs = verdicts.jobs_of(api, run_id)
            if not any(job.get("name") == PROPOSE_JOB for job in jobs):
                log(f"{SUPPORT_WORKFLOW} run {run_id} has no '{PROPOSE_JOB}' job; skipping")
                return 0
            propose = verdicts.named_job(jobs, PROPOSE_JOB, run_id)
            job_id = propose["id"]
            state = verdicts.state_of(propose)
            if state in ("skipped", "cancelled"):
                log(f"{SUPPORT_WORKFLOW} run {run_id}'s '{PROPOSE_JOB}' job {job_id} is {state}; skipping")
                return 0
            if state == "not-started":
                log(
                    f"{SUPPORT_WORKFLOW} run {run_id}'s '{PROPOSE_JOB}' job {job_id} has not started; "
                    f"it will read the newly signed cw-egress fingerprint tag when it runs"
                )
                return 0
            if state in ("success", "failure"):
                text = api.get_text(f"/actions/jobs/{job_id}/logs")
                if any(line in text for line in ALREADY_HANDLED):
                    log(
                        f"{SUPPORT_WORKFLOW} run {run_id}'s '{PROPOSE_JOB}' job {job_id} "
                        f"already handled the cw-egress pin for {sha}"
                    )
                    return 0
                if refused:
                    log(
                        f"::warning::Forgejo refused to rerun {SUPPORT_WORKFLOW} run {run_id}'s "
                        f"'{PROPOSE_JOB}' job {job_id} (HTTP 400); next main push will propose the pin"
                    )
                    return 0
                status = api.post(f"/actions/jobs/{job_id}/rerun")
                if status in (200, 201, 204):
                    log(
                        f"reran {SUPPORT_WORKFLOW} run {run_id}'s '{PROPOSE_JOB}' job {job_id} "
                        f"for {sha} after cw-egress signing completed"
                    )
                    return 0
                if status != 400:
                    log(
                        f"::warning::Forgejo refused to rerun {SUPPORT_WORKFLOW} run {run_id}'s "
                        f"'{PROPOSE_JOB}' job {job_id} (HTTP {status}); next main push will propose the pin"
                    )
                    return 0
                refused = True
            else:
                refused = False
            if clock() >= deadline:
                log(
                    f"::warning::{SUPPORT_WORKFLOW} run {run_id}'s '{PROPOSE_JOB}' job {job_id} was still "
                    f"running after {int(wait_seconds)} s; next main push will propose the pin if needed"
                )
                return 0
            sleep(poll_seconds)
    except verdicts.Unproven as exc:
        log(f"::warning::cannot trigger cw-egress pin proposal for {sha} ({exc}); next main push will propose")
        return 0


def seconds(environ: dict[str, str], key: str, default: int) -> int:
    value = environ.get(key, "")
    if not value:
        return default
    if not re.fullmatch(r"[0-9]+", value):
        raise SystemExit(f"{key} must be a whole number of seconds")
    return int(value)


def main() -> int:
    environ = dict(os.environ)
    if environ.get("GITHUB_EVENT_NAME") != "push" or environ.get("GITHUB_REF") != "refs/heads/main":
        print("::error::only main's push deploy-dev run triggers cw-egress pin proposal", file=sys.stderr)
        return 2
    sha = environ.get("GITHUB_SHA", "")
    if not HEX40_RE.fullmatch(sha):
        print("::error::the workflow commit is invalid", file=sys.stderr)
        return 2
    try:
        api = verdicts.ForgejoAPI.from_environ(environ)
    except verdicts.Unproven as exc:
        print(f"::warning::cannot trigger cw-egress pin proposal: Forgejo API unusable ({exc})")
        return 0
    return trigger(
        api,
        sha,
        wait_seconds=seconds(environ, "CODEWIRE_EGRESS_PIN_PROPOSE_WAIT_SECONDS", DEFAULT_WAIT_SECONDS),
        poll_seconds=seconds(environ, "CODEWIRE_EGRESS_PIN_PROPOSE_POLL_SECONDS", DEFAULT_POLL_SECONDS),
    )


if __name__ == "__main__":
    raise SystemExit(main())
