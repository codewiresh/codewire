#!/usr/bin/env python3
"""Unit tests for scripts/ci/deploy/rerun-egress-pin-propose.py."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/ci/deploy/rerun-egress-pin-propose.py"
METAL_WORKER_SCRIPT = ROOT / "scripts/ci/deploy/rerun-metal-worker-pin-propose.py"
POD_RUNTIME_SCRIPT = ROOT / "scripts/ci/deploy/rerun-pod-runtime-pin-propose.py"
WORKFLOW = ROOT / ".gitea/workflows/deploy-dev.yaml"
SHA = "426f278a03de913092b12b58f0b43af10fbdcb43"


def load_module(path: Path = SCRIPT, name: str = "codewire_ci_rerun_egress_pin_propose"):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = load_module()
mw_mod = load_module(METAL_WORKER_SCRIPT, "codewire_ci_rerun_metal_worker_pin_propose")
pr_mod = load_module(POD_RUNTIME_SCRIPT, "codewire_ci_rerun_pod_runtime_pin_propose")


class FakeAPI:
    def __init__(self, runs: list[dict[str, Any]], jobs_seq: list[list[dict[str, Any]]], logs: str = "", post_statuses: list[int] | None = None):
        self.runs = runs
        self.jobs_seq = list(jobs_seq)
        self.logs = logs
        self.post_statuses = list(post_statuses or [201])
        self.posts: list[str] = []

    def get_json(self, path: str) -> Any:
        if path.startswith("/actions/runs?"):
            return {"workflow_runs": self.runs, "total_count": len(self.runs)}
        if "/jobs?" in path:
            jobs = self.jobs_seq.pop(0) if len(self.jobs_seq) > 1 else self.jobs_seq[0]
            return {"jobs": jobs, "total_count": len(jobs)}
        raise AssertionError(f"unexpected GET {path}")

    def get_text(self, path: str) -> str:
        if path.endswith("/logs"):
            return self.logs
        raise AssertionError(f"unexpected GET text {path}")

    def post(self, path: str) -> int:
        self.posts.append(path)
        if len(self.post_statuses) > 1:
            return self.post_statuses.pop(0)
        return self.post_statuses[0]


def support_run(run_id: int = 124696) -> dict[str, Any]:
    return {
        "id": run_id,
        "path": "support-images.yaml@refs/heads/main",
        "event": "push",
        "head_branch": "main",
        "head_sha": SHA,
        "status": "completed",
    }


def propose_job(job_id: int = 968247, status: str = "completed", conclusion: str = "success") -> dict[str, Any]:
    return {
        "id": job_id,
        "name": mod.PROPOSE_JOB,
        "status": status,
        "conclusion": conclusion,
    }


class RerunEgressPinProposeTest(unittest.TestCase):
    def test_reruns_when_propose_finished_before_signing(self) -> None:
        api = FakeAPI(
            [support_run()],
            [[propose_job()]],
            logs="egress image pin: no signed image of fingerprint abc yet; Dev delivery signs one after main CI verifies it\n",
        )
        messages: list[str] = []
        rc = mod.trigger(api, SHA, log=messages.append)
        self.assertEqual(rc, 0)
        self.assertEqual(api.posts, ["/actions/jobs/968247/rerun"])
        self.assertTrue(any("reran support-images.yaml run 124696" in m for m in messages))

    def test_skips_rerun_when_already_proposed(self) -> None:
        api = FakeAPI(
            [support_run()],
            [[propose_job()]],
            logs="egress image pin: updated the open proposal on automation/egress-image-pin to sha256:abc\n",
        )
        messages: list[str] = []
        rc = mod.trigger(api, SHA, log=messages.append)
        self.assertEqual(rc, 0)
        self.assertEqual(api.posts, [])
        self.assertTrue(any("already handled" in m for m in messages))

    def test_skips_rerun_when_job_not_started(self) -> None:
        api = FakeAPI([support_run()], [[propose_job(status="queued", conclusion="")]])
        messages: list[str] = []
        rc = mod.trigger(api, SHA, log=messages.append)
        self.assertEqual(rc, 0)
        self.assertEqual(api.posts, [])
        self.assertTrue(any("has not started" in m for m in messages))

    def test_waits_for_running_job_then_reruns_if_it_missed_tag(self) -> None:
        api = FakeAPI(
            [support_run()],
            [
                [propose_job(status="in_progress", conclusion="")],
                [propose_job(status="completed", conclusion="success")],
            ],
            logs="egress image pin: no signed image of fingerprint abc yet\n",
        )
        now = [0.0]

        def fake_sleep(dt: float) -> None:
            now[0] += dt

        rc = mod.trigger(api, SHA, wait_seconds=30, poll_seconds=5, sleep=fake_sleep, clock=lambda: now[0], log=lambda _: None)
        self.assertEqual(rc, 0)
        self.assertEqual(api.posts, ["/actions/jobs/968247/rerun"])

    def test_missing_support_run_is_non_fatal(self) -> None:
        api = FakeAPI([], [[]])
        messages: list[str] = []
        rc = mod.trigger(api, SHA, log=messages.append)
        self.assertEqual(rc, 0)
        self.assertEqual(api.posts, [])

    def test_http_error_warns_and_exits_zero(self) -> None:
        api = FakeAPI([support_run()], [[propose_job()]], logs="no signed image yet\n", post_statuses=[500])
        messages: list[str] = []
        rc = mod.trigger(api, SHA, log=messages.append)
        self.assertEqual(rc, 0)
        self.assertTrue(any("::warning::" in m for m in messages))

    def test_deploy_dev_workflow_wires_trigger_after_fp_tag(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        steps = workflow["jobs"]["sign-egress-image"]["steps"]
        names = [s.get("name", "") for s in steps]
        tag_idx = names.index("Publish the cw-egress fingerprint tag")
        trigger_idx = names.index("Trigger cw-egress image pin proposal")
        self.assertGreater(trigger_idx, tag_idx)
        step = steps[trigger_idx]
        self.assertTrue(step.get("continue-on-error"))
        self.assertEqual(step.get("env", {}).get("GITEA_TOKEN"), "${{ github.token }}")
        self.assertEqual(step.get("run", "").strip(), "python3 -I -B scripts/ci/deploy/rerun-egress-pin-propose.py")

    def test_metal_worker_reruns_when_propose_finished_before_signing(self) -> None:
        api = FakeAPI(
            [support_run()],
            [[{"id": 968248, "name": mw_mod.PROPOSE_JOB, "status": "completed", "conclusion": "success"}]],
            logs="metal-worker image pin: no signed image of fingerprint abc yet; Dev delivery signs one after main CI verifies it\n",
        )
        messages: list[str] = []
        rc = mw_mod.trigger(api, SHA, log=messages.append)
        self.assertEqual(rc, 0)
        self.assertEqual(api.posts, ["/actions/jobs/968248/rerun"])
        self.assertTrue(any("cw-metal-worker signing completed" in m for m in messages))

    def test_metal_worker_skips_rerun_when_already_proposed(self) -> None:
        api = FakeAPI(
            [support_run()],
            [[{"id": 968248, "name": mw_mod.PROPOSE_JOB, "status": "completed", "conclusion": "success"}]],
            logs="metal-worker image pin: opened proposal #12 for sha256:abc\n",
        )
        messages: list[str] = []
        rc = mw_mod.trigger(api, SHA, log=messages.append)
        self.assertEqual(rc, 0)
        self.assertEqual(api.posts, [])
        self.assertTrue(any("already handled" in m for m in messages))

    def test_deploy_dev_workflow_wires_metal_worker_trigger_after_fp_tag(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        steps = workflow["jobs"]["sign-metal-worker-image"]["steps"]
        names = [s.get("name", "") for s in steps]
        tag_idx = names.index("Publish the metal-worker fingerprint tag")
        trigger_idx = names.index("Trigger cw-metal-worker image pin proposal")
        self.assertGreater(trigger_idx, tag_idx)
        step = steps[trigger_idx]
        self.assertTrue(step.get("continue-on-error"))
        self.assertEqual(step.get("env", {}).get("GITEA_TOKEN"), "${{ github.token }}")
        self.assertEqual(step.get("run", "").strip(), "python3 -I -B scripts/ci/deploy/rerun-metal-worker-pin-propose.py")

    def test_pod_runtime_reruns_when_propose_finished_before_signing(self) -> None:
        api = FakeAPI(
            [support_run()],
            [[{"id": 968249, "name": pr_mod.PROPOSE_JOB, "status": "completed", "conclusion": "success"}]],
            logs="pod-runtime image pin: no signed image of fingerprint abc yet; Dev delivery signs one after main CI verifies it\n",
        )
        messages: list[str] = []
        rc = pr_mod.trigger(api, SHA, log=messages.append)
        self.assertEqual(rc, 0)
        self.assertEqual(api.posts, ["/actions/jobs/968249/rerun"])
        self.assertTrue(any("pod-runtime signing completed" in m for m in messages))

    def test_pod_runtime_skips_rerun_when_already_proposed(self) -> None:
        api = FakeAPI(
            [support_run()],
            [[{"id": 968249, "name": pr_mod.PROPOSE_JOB, "status": "completed", "conclusion": "success"}]],
            logs="pod-runtime image pin: opened proposal #12 for sha256:abc\n",
        )
        messages: list[str] = []
        rc = pr_mod.trigger(api, SHA, log=messages.append)
        self.assertEqual(rc, 0)
        self.assertEqual(api.posts, [])
        self.assertTrue(any("already handled" in m for m in messages))

    def test_deploy_dev_workflow_wires_pod_runtime_trigger_after_fp_tag(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        steps = workflow["jobs"]["sign-pod-runtime-image"]["steps"]
        names = [s.get("name", "") for s in steps]
        tag_idx = names.index("Publish the pod-runtime fingerprint tag")
        trigger_idx = names.index("Trigger pod-runtime image pin proposal")
        self.assertGreater(trigger_idx, tag_idx)
        step = steps[trigger_idx]
        self.assertTrue(step.get("continue-on-error"))
        self.assertEqual(step.get("env", {}).get("GITEA_TOKEN"), "${{ github.token }}")
        self.assertEqual(step.get("run", "").strip(), "python3 -I -B scripts/ci/deploy/rerun-pod-runtime-pin-propose.py")


if __name__ == "__main__":
    unittest.main()
