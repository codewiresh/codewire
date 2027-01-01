from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ADAPTER = Path(__file__).parents[1] / "apply-deploy-plan.py"
HEAD = "a" * 40
TREE = "b" * 40
BASE = "c" * 40
RUNTIME_ARTIFACTS = (
    "dashboard_image",
    "daemon_image",
    "derp_image",
    "services_image",
    "mesh_image",
)
ARTIFACTS = ("dev_release_tree", "dev_acceptance_harness", "metal_worker_image", *RUNTIME_ARTIFACTS)
EGRESS_FINGERPRINT = "f" * 64
POD_RUNTIME_FINGERPRINT = "a" * 64
KVM_DEVICE_PLUGIN_FINGERPRINT = "c" * 64
METAL_WORKER_FINGERPRINT = "1" * 64
TRUSTEE_CUSTODY_FINGERPRINT = "3" * 64
WORKSPACE_DISK_FINGERPRINT = "e" * 64


def plan_document(
    states: dict[str, str] | None = None,
    *,
    baseline_valid: bool = True,
    egress: dict | None = None,
    pod_runtime: dict | None = None,
    kvm_device_plugin: dict | None = None,
    metal_worker: dict | None = None,
    trustee_custody: dict | None = None,
    workspace_disk: dict | None = None,
) -> dict:
    effective_states = {name: "unaffected" for name in ARTIFACTS}
    effective_states.update(states or {})
    return {
        "schema": "codewire.ci-plan/v1",
        "trusted_policy": {
            "commit": HEAD,
            "policy_sha256": "d" * 64,
            "graph_sha256": "e" * 64,
        },
        "baseline": {
            "schema": "codewire.ci-baseline/v1",
            "mode": "deployed_source",
            "target_base_commit": HEAD,
            "baseline_commit": BASE if baseline_valid else HEAD,
            "head_commit": HEAD,
            "head_tree": TREE,
            "provenance": {},
            "validation": {
                "valid": baseline_valid,
                "reasons": [] if baseline_valid else ["candidate unavailable"],
            },
        },
        "verification": {},
        "artifacts": {
            **{name: {"state": effective_states[name]} for name in ARTIFACTS},
            "egress_image": egress
            if egress is not None
            else {"state": "unaffected", "head_fingerprint": EGRESS_FINGERPRINT},
            "pod_runtime_image": pod_runtime
            if pod_runtime is not None
            else {"state": "unaffected", "head_fingerprint": POD_RUNTIME_FINGERPRINT},
            "kvm_device_plugin_image": kvm_device_plugin
            if kvm_device_plugin is not None
            else {"state": "unaffected", "head_fingerprint": KVM_DEVICE_PLUGIN_FINGERPRINT},
            "metal_worker_image": metal_worker
            if metal_worker is not None
            else {
                "state": effective_states["metal_worker_image"],
                "head_fingerprint": METAL_WORKER_FINGERPRINT,
            },
            "trustee_custody_image": trustee_custody
            if trustee_custody is not None
            else {"state": "unaffected", "head_fingerprint": TRUSTEE_CUSTODY_FINGERPRINT},
            "workspace_disk_image": workspace_disk
            if workspace_disk is not None
            else {"state": "unaffected", "head_fingerprint": WORKSPACE_DISK_FINGERPRINT},
        },
        "degraded_reasons": [],
    }


class DeployPlanAdapterTests(unittest.TestCase):
    def apply(
        self, document: object, *, head: str = HEAD, tree: str = TREE
    ) -> tuple[dict[str, str], str]:
        return self.apply_raw(
            json.dumps(document, sort_keys=True) + "\n", head=head, tree=tree
        )

    def apply_raw(
        self, raw: str, *, head: str = HEAD, tree: str = TREE
    ) -> tuple[dict[str, str], str]:
        with tempfile.TemporaryDirectory(prefix="codewire-deploy-adapter-test-") as temporary:
            plan = Path(temporary) / "plan.json"
            plan.write_text(raw)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ADAPTER),
                    "--plan",
                    str(plan),
                    "--head",
                    head,
                    "--head-tree",
                    tree,
                ],
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return (
            dict(line.split("=", 1) for line in completed.stdout.splitlines()),
            completed.stderr,
        )

    def test_unaffected_release_and_runtime_artifacts_skip_deployment(self) -> None:
        outputs, _ = self.apply(plan_document())
        self.assertEqual(outputs["deploy_dev"], "false")
        self.assertEqual(outputs["reason"], "artifacts_unaffected")
        self.assertEqual(outputs["baseline_sha"], BASE)
        self.assertEqual(outputs["baseline_valid"], "true")

    def test_dev_release_tree_change_selects_atomic_deployment(self) -> None:
        outputs, _ = self.apply(plan_document({"dev_release_tree": "affected"}))
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "dev_release_affected")
        self.assertEqual(outputs["dev_release_tree_state"], "affected")
        self.assertIn("dev_release_tree:affected", outputs["matched_categories"])

    def test_acceptance_harness_change_selects_exact_source_promotion(self) -> None:
        outputs, _ = self.apply(plan_document({"dev_acceptance_harness": "affected"}))
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "dev_acceptance_affected")
        self.assertEqual(outputs["dev_acceptance_harness_state"], "affected")
        self.assertEqual(outputs["dev_release_tree_state"], "unaffected")
        for artifact in RUNTIME_ARTIFACTS:
            self.assertEqual(outputs[f"{artifact}_state"], "unaffected")
        self.assertEqual(
            outputs["matched_categories"],
            "dev_release_tree:unaffected,dev_acceptance_harness:affected,metal_worker_image:unaffected,"
            + ",".join(f"{name}:unaffected" for name in RUNTIME_ARTIFACTS),
        )

    def test_acceptance_harness_reason_never_hides_release_or_runtime_changes(self) -> None:
        for states, reason in (
            ({"dev_release_tree": "affected"}, "dev_release_affected"),
            ({"services_image": "affected"}, "artifact_affected"),
            ({"mesh_image": "unclassified"}, "artifact_unclassified"),
        ):
            with self.subTest(states=states):
                outputs, _ = self.apply(
                    plan_document({"dev_acceptance_harness": "affected", **states})
                )
                self.assertEqual(outputs["deploy_dev"], "true")
                self.assertEqual(outputs["reason"], reason)

    def test_unclassified_acceptance_harness_selects_deployment(self) -> None:
        outputs, _ = self.apply(plan_document({"dev_acceptance_harness": "unclassified"}))
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "artifact_unclassified")

    def test_plan_without_acceptance_harness_fact_fails_closed(self) -> None:
        document = plan_document()
        del document["artifacts"]["dev_acceptance_harness"]
        outputs, error = self.apply(document)
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "plan_invalid")
        self.assertIn("plan omits artifact dev_acceptance_harness", error)

    def test_each_affected_artifact_selects_atomic_runtime_set(self) -> None:
        for artifact in RUNTIME_ARTIFACTS:
            with self.subTest(artifact=artifact):
                outputs, _ = self.apply(plan_document({artifact: "affected"}))
                self.assertEqual(outputs["deploy_dev"], "true")
                self.assertEqual(outputs["reason"], "artifact_affected")
                self.assertEqual(outputs[f"{artifact}_state"], "affected")

    def test_unclassified_artifact_selects_atomic_runtime_set(self) -> None:
        outputs, _ = self.apply(plan_document({"mesh_image": "unclassified"}))
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "artifact_unclassified")

    def test_invalid_baseline_requires_every_artifact_unclassified(self) -> None:
        states = {name: "unclassified" for name in ARTIFACTS}
        outputs, _ = self.apply(plan_document(states, baseline_valid=False))
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "baseline_invalid")
        self.assertEqual(outputs["baseline_valid"], "false")

        contradictory, error = self.apply(
            plan_document({"dashboard_image": "unclassified"}, baseline_valid=False)
        )
        self.assertEqual(contradictory["deploy_dev"], "true")
        self.assertEqual(contradictory["reason"], "plan_invalid")
        self.assertIn("selecting the atomic runtime set", error)

    def test_malformed_wrong_head_or_wrong_mode_plan_fails_closed(self) -> None:
        malformed, malformed_error = self.apply({"schema": "wrong"})
        self.assertEqual(malformed["deploy_dev"], "true")
        self.assertEqual(malformed["reason"], "plan_invalid")
        self.assertIn("selecting the atomic runtime set", malformed_error)

        wrong_head = plan_document()
        wrong_head["baseline"]["head_commit"] = "f" * 40
        outputs, _ = self.apply(wrong_head)
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["head_sha"], HEAD)
        self.assertEqual(outputs["head_tree"], TREE)

        wrong_mode = plan_document()
        wrong_mode["baseline"]["mode"] = "published_support_pair"
        outputs, _ = self.apply(wrong_mode)
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "plan_invalid")

    def test_duplicate_plan_keys_fail_closed(self) -> None:
        outputs, error = self.apply_raw(
            '{"schema":"codewire.ci-plan/v1","schema":"wrong"}\n'
        )
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "plan_invalid")
        self.assertIn("duplicate JSON key", error)

    # cw-egress is built and signed by Dev delivery's workflow, never
    # delivered by it: its fingerprint keys the image, and its state selects
    # nothing.
    def test_the_egress_fingerprint_is_passed_on(self) -> None:
        outputs, _ = self.apply(plan_document())
        self.assertEqual(outputs["egress_image_fingerprint"], EGRESS_FINGERPRINT)

    def test_an_egress_change_alone_selects_no_delivery(self) -> None:
        outputs, _ = self.apply(
            plan_document(egress={"state": "affected", "head_fingerprint": "e" * 64})
        )
        self.assertEqual(outputs["deploy_dev"], "false")
        self.assertEqual(outputs["egress_image_fingerprint"], "e" * 64)
        self.assertNotIn("egress_image", outputs["matched_categories"])

    def test_no_fingerprint_builds_no_egress_image(self) -> None:
        outputs, _ = self.apply(
            plan_document(egress={"state": "unclassified", "head_fingerprint": None})
        )
        self.assertEqual(outputs["egress_image_fingerprint"], "")

    def test_a_malformed_egress_fingerprint_fails_closed(self) -> None:
        for fingerprint in ("F" * 64, 7):
            egress = {"state": "unaffected", "head_fingerprint": fingerprint}
            with self.subTest(fingerprint=fingerprint):
                outputs, _ = self.apply(plan_document(egress=egress))
                self.assertEqual(outputs["reason"], "plan_invalid")
                self.assertEqual(outputs["egress_image_fingerprint"], "")

    # The standard pod-runtime image (#5602) is keyed the same way.
    def test_the_pod_runtime_fingerprint_is_passed_on_and_selects_nothing(self) -> None:
        outputs, _ = self.apply(
            plan_document(pod_runtime={"state": "affected", "head_fingerprint": "b" * 64})
        )
        self.assertEqual(outputs["deploy_dev"], "false")
        self.assertEqual(outputs["pod_runtime_image_fingerprint"], "b" * 64)
        self.assertNotIn("pod_runtime_image", outputs["matched_categories"])

    def test_no_pod_runtime_fingerprint_builds_no_pod_runtime_image(self) -> None:
        outputs, _ = self.apply(
            plan_document(pod_runtime={"state": "unclassified", "head_fingerprint": None})
        )
        self.assertEqual(outputs["pod_runtime_image_fingerprint"], "")

    def test_a_malformed_pod_runtime_fingerprint_fails_closed(self) -> None:
        outputs, _ = self.apply(
            plan_document(pod_runtime={"state": "unaffected", "head_fingerprint": "B" * 64})
        )
        self.assertEqual(outputs["reason"], "plan_invalid")
        self.assertEqual(outputs["pod_runtime_image_fingerprint"], "")

    # The /dev/kvm device plugin's image (#6202) is keyed the same way.
    def test_the_device_plugin_fingerprint_is_passed_on_and_selects_nothing(self) -> None:
        outputs, _ = self.apply(
            plan_document(kvm_device_plugin={"state": "affected", "head_fingerprint": "d" * 64})
        )
        self.assertEqual(outputs["deploy_dev"], "false")
        self.assertEqual(outputs["kvm_device_plugin_image_fingerprint"], "d" * 64)
        self.assertNotIn("kvm_device_plugin_image", outputs["matched_categories"])

    def test_no_device_plugin_fingerprint_builds_no_device_plugin_image(self) -> None:
        outputs, _ = self.apply(
            plan_document(kvm_device_plugin={"state": "unclassified", "head_fingerprint": None})
        )
        self.assertEqual(outputs["kvm_device_plugin_image_fingerprint"], "")

    def test_a_malformed_device_plugin_fingerprint_fails_closed(self) -> None:
        outputs, _ = self.apply(
            plan_document(kvm_device_plugin={"state": "unaffected", "head_fingerprint": "D" * 64})
        )
        self.assertEqual(outputs["reason"], "plan_invalid")
        self.assertEqual(outputs["kvm_device_plugin_image_fingerprint"], "")

    # The bare-metal Talos worker image (#8109) is delivered atomically in the
    # schemaVersion 2 OCI release manifest, so changes to it select Dev delivery.
    def test_an_affected_metal_worker_image_selects_dev_delivery(self) -> None:
        outputs, _ = self.apply(
            plan_document(metal_worker={"state": "affected", "head_fingerprint": "2" * 64})
        )
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "metal_worker_affected")
        self.assertEqual(outputs["metal_worker_image_state"], "affected")
        self.assertEqual(outputs["metal_worker_image_fingerprint"], "2" * 64)
        self.assertIn("metal_worker_image:affected", outputs["matched_categories"])

    def test_no_metal_worker_fingerprint_fails_closed_for_dev_delivery_and_builds_no_image(self) -> None:
        outputs, _ = self.apply(
            plan_document(metal_worker={"state": "unclassified", "head_fingerprint": None})
        )
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "artifact_unclassified")
        self.assertEqual(outputs["metal_worker_image_fingerprint"], "")

    def test_a_malformed_metal_worker_fingerprint_fails_closed(self) -> None:
        outputs, _ = self.apply(
            plan_document(metal_worker={"state": "unaffected", "head_fingerprint": "G" * 64})
        )
        self.assertEqual(outputs["reason"], "plan_invalid")
        self.assertEqual(outputs["metal_worker_image_fingerprint"], "")

    def test_plan_without_metal_worker_fact_fails_closed(self) -> None:
        document = plan_document()
        del document["artifacts"]["metal_worker_image"]
        outputs, error = self.apply(document)
        self.assertEqual(outputs["deploy_dev"], "true")
        self.assertEqual(outputs["reason"], "plan_invalid")
        self.assertIn("plan omits artifact metal_worker_image", error)

    # The in-TEE SEV-SNP Trustee custody daemon image (#76) is keyed the same way.
    def test_the_trustee_custody_fingerprint_is_passed_on_and_selects_nothing(self) -> None:
        outputs, _ = self.apply(
            plan_document(trustee_custody={"state": "affected", "head_fingerprint": "4" * 64})
        )
        self.assertEqual(outputs["deploy_dev"], "false")
        self.assertEqual(outputs["trustee_custody_image_fingerprint"], "4" * 64)
        self.assertNotIn("trustee_custody_image", outputs["matched_categories"])

    def test_no_trustee_custody_fingerprint_builds_no_trustee_custody_image(self) -> None:
        outputs, _ = self.apply(
            plan_document(trustee_custody={"state": "unclassified", "head_fingerprint": None})
        )
        self.assertEqual(outputs["trustee_custody_image_fingerprint"], "")

    def test_a_malformed_trustee_custody_fingerprint_fails_closed(self) -> None:
        outputs, _ = self.apply(
            plan_document(trustee_custody={"state": "unaffected", "head_fingerprint": "G" * 64})
        )
        self.assertEqual(outputs["reason"], "plan_invalid")
        self.assertEqual(outputs["trustee_custody_image_fingerprint"], "")

    # The standard workspace disk (#5602), built on the KVM runner, likewise.
    def test_the_workspace_disk_fingerprint_is_passed_on_and_selects_nothing(self) -> None:
        outputs, _ = self.apply(
            plan_document(workspace_disk={"state": "affected", "head_fingerprint": "f" * 64})
        )
        self.assertEqual(outputs["deploy_dev"], "false")
        self.assertEqual(outputs["workspace_disk_image_fingerprint"], "f" * 64)
        self.assertNotIn("workspace_disk_image", outputs["matched_categories"])

    def test_no_workspace_disk_fingerprint_builds_no_disk(self) -> None:
        outputs, _ = self.apply(
            plan_document(workspace_disk={"state": "unclassified", "head_fingerprint": None})
        )
        self.assertEqual(outputs["workspace_disk_image_fingerprint"], "")

    def test_a_malformed_workspace_disk_fingerprint_fails_closed(self) -> None:
        outputs, _ = self.apply(
            plan_document(workspace_disk={"state": "unaffected", "head_fingerprint": "F" * 64})
        )
        self.assertEqual(outputs["reason"], "plan_invalid")
        self.assertEqual(outputs["workspace_disk_image_fingerprint"], "")

    def test_core_and_workspace_fingerprints_pass_through_and_fail_closed(self) -> None:
        doc = plan_document()
        for idx, name in enumerate(RUNTIME_ARTIFACTS, start=1):
            doc["artifacts"][name]["head_fingerprint"] = f"{idx:064x}"
        doc["artifacts"]["workspace_image"] = {
            "state": "unaffected",
            "head_fingerprint": "9" * 64,
        }
        outputs, _ = self.apply(doc)
        self.assertEqual(outputs["dashboard_image_fingerprint"], f"{1:064x}")
        self.assertEqual(outputs["daemon_image_fingerprint"], f"{2:064x}")
        self.assertEqual(outputs["derp_image_fingerprint"], f"{3:064x}")
        self.assertEqual(outputs["services_image_fingerprint"], f"{4:064x}")
        self.assertEqual(outputs["mesh_image_fingerprint"], f"{5:064x}")
        self.assertEqual(outputs["workspace_image_fingerprint"], "9" * 64)

        doc["artifacts"]["workspace_image"]["head_fingerprint"] = "Z" * 64
        bad_outputs, _ = self.apply(doc)
        self.assertEqual(bad_outputs["reason"], "plan_invalid")
        self.assertEqual(bad_outputs["workspace_image_fingerprint"], "")


if __name__ == "__main__":
    unittest.main()
