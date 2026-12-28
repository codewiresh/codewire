#!/usr/bin/env python3
"""Unit tests for scripts/runtime/tests/verify-smoke-rpc-proto.py."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

TESTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parents[2]
PROTO_ROOT = REPO_ROOT / "proto" / "codewire"
SCRIPTS_ROOT = REPO_ROOT / "scripts" / "runtime"

spec = importlib.util.spec_from_file_location(
    "verify_smoke_rpc_proto", TESTS_DIR / "verify-smoke-rpc-proto.py"
)
assert spec is not None and spec.loader is not None
verifier = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = verifier
spec.loader.exec_module(verifier)


class TestVerifySmokeRpcProto(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = verifier.ProtoRegistry()
        cls.registry.load_directory(PROTO_ROOT)

    def test_live_runtime_scripts_pass(self) -> None:
        checked, errors = verifier.verify_scripts_tree(PROTO_ROOT, SCRIPTS_ROOT, REPO_ROOT)
        self.assertEqual(errors, [], f"unexpected errors: {errors}")
        # Expect all discovered Connect RPC call sites across shell and Python scripts.
        self.assertGreaterEqual(checked, 36)

    def test_reserved_top_level_create_environment_fields_fail(self) -> None:
        for reserved_field in ("cpuMillicores", "memoryMb", "diskGb", "image"):
            with self.subTest(field=reserved_field):
                payload = {
                    "orgId": "org-1",
                    "name": "smoke-test",
                    "isolationTier": "ISOLATION_TIER_STANDARD",
                    "projectSpec": {"schemaVersion": 1, "image": "workspace"},
                    reserved_field: 123 if reserved_field != "image" else "workspace",
                }
                errors = verifier.validate_payload(
                    self.registry,
                    "codewire.v1.EnvironmentService/CreateEnvironment",
                    payload,
                    "synthetic:1",
                )
                self.assertTrue(
                    any("reserved field" in e and reserved_field in e for e in errors),
                    f"expected reserved field error for {reserved_field}, got: {errors}",
                )

    def test_invalid_enum_literal_fails(self) -> None:
        payload = {
            "orgId": "org-1",
            "name": "smoke-test",
            "isolationTier": "standard",
            "projectSpec": {"schemaVersion": 1, "image": "workspace"},
        }
        errors = verifier.validate_payload(
            self.registry,
            "codewire.v1.EnvironmentService/CreateEnvironment",
            payload,
            "synthetic:1",
        )
        self.assertTrue(
            any("invalid enum literal 'standard'" in e for e in errors),
            f"expected invalid enum literal error, got: {errors}",
        )

    def test_missing_required_project_spec_fails(self) -> None:
        payload = {
            "orgId": "org-1",
            "name": "smoke-test",
            "isolationTier": "ISOLATION_TIER_STANDARD",
        }
        errors = verifier.validate_payload(
            self.registry,
            "codewire.v1.EnvironmentService/CreateEnvironment",
            payload,
            "synthetic:1",
        )
        self.assertTrue(
            any("missing required nested 'projectSpec'" in e for e in errors),
            f"expected missing projectSpec error, got: {errors}",
        )

    def test_unknown_nested_resource_field_fails(self) -> None:
        payload = {
            "orgId": "org-1",
            "name": "smoke-test",
            "isolationTier": "ISOLATION_TIER_STANDARD",
            "projectSpec": {
                "schemaVersion": 1,
                "image": "workspace",
                "resources": {
                    "cpuMillicores": 2000,
                    "memoryMb": 4096,
                    "diskGib": 10,
                },
            },
        }
        errors = verifier.validate_payload(
            self.registry,
            "codewire.v1.EnvironmentService/CreateEnvironment",
            payload,
            "synthetic:1",
        )
        self.assertTrue(
            any("unknown field 'projectSpec.resources.memoryMb'" in e for e in errors),
            f"expected unknown nested field error, got: {errors}",
        )

    def test_snake_case_field_rejected(self) -> None:
        payload = {
            "org_id": "org-1",
            "volumeId": "vol-1",
        }
        errors = verifier.validate_payload(
            self.registry,
            "codewire.v1.VolumeService/GetVolume",
            payload,
            "synthetic:1",
        )
        self.assertTrue(
            any("non-canonical snake_case field 'org_id'" in e for e in errors),
            f"expected snake_case rejection, got: {errors}",
        )

    def test_unknown_rpc_method_fails(self) -> None:
        errors = verifier.validate_payload(
            self.registry,
            "codewire.v1.EnvironmentService/DoesNotExist",
            {},
            "synthetic:1",
        )
        self.assertTrue(
            any("unknown Connect RPC method" in e for e in errors),
            f"expected unknown RPC error, got: {errors}",
        )

    def test_shell_extraction_catches_reserved_field_and_raw_enum(self) -> None:
        bad_shell = """#!/usr/bin/env bash
SMOKE_ISOLATION_TIER="${SMOKE_ISOLATION_TIER:-standard}"
create_bad() {
  jq -n \\
    --arg org "$ORG_ID" \\
    --arg tier "$SMOKE_ISOLATION_TIER" \\
    --argjson cpu 2000 \\
    '{
      orgId: $org,
      isolationTier: $tier,
      cpuMillicores: $cpu
    }' >"$payload"
  core_lifecycle_connect_rpc codewire.v1.EnvironmentService CreateEnvironment "$payload" "$resp"
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            script = root / "bad-smoke.sh"
            script.write_text(bad_shell, encoding="utf-8")
            checked, errors = verifier.verify_scripts_tree(PROTO_ROOT, root, root)
        self.assertEqual(checked, 1)
        self.assertTrue(
            any("reserved field 'cpuMillicores'" in e for e in errors),
            f"expected reserved field failure in shell script, got: {errors}",
        )
        self.assertTrue(
            any("invalid enum literal 'standard'" in e for e in errors),
            f"expected invalid enum literal failure in shell script, got: {errors}",
        )
        self.assertTrue(
            any("missing required nested 'projectSpec'" in e for e in errors),
            f"expected missing projectSpec failure in shell script, got: {errors}",
        )

    def test_python_extraction_catches_reserved_field_and_bad_enum(self) -> None:
        bad_py = """
def run(client, org_id):
    payload = {
        "orgId": org_id,
        "isolationTier": "standard",
        "cpuMillicores": 2000,
    }
    client.call("codewire.v1.EnvironmentService/CreateEnvironment", payload)
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            script = root / "bad_smoke.py"
            script.write_text(bad_py, encoding="utf-8")
            checked, errors = verifier.verify_scripts_tree(PROTO_ROOT, root, root)
        self.assertEqual(checked, 1)
        self.assertTrue(any("reserved field 'cpuMillicores'" in e for e in errors), errors)
        self.assertTrue(any("invalid enum literal 'standard'" in e for e in errors), errors)
        self.assertTrue(any("missing required nested 'projectSpec'" in e for e in errors), errors)

    def test_jsonl_fixture_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jsonl = pathlib.Path(tmp) / "captured.jsonl"
            records = [
                {
                    "rpc": "codewire.v1.VolumeService/CreateVolume",
                    "payload": {"orgId": "org-1", "name": "vol-a", "sizeGib": 1},
                },
                {
                    "rpc": "codewire.v1.EnvironmentService/CreateEnvironment",
                    "payload": {
                        "orgId": "org-1",
                        "name": "env-a",
                        "isolationTier": "ISOLATION_TIER_STANDARD",
                        "projectSpec": {
                            "schemaVersion": 1,
                            "image": "workspace",
                            "resources": {
                                "cpuMillicores": 2000,
                                "memoryMib": 4096,
                                "diskGib": 10,
                            },
                        },
                        "volumes": [
                            {"volumeId": "vol-1", "mountPath": "/mnt/data", "readOnly": False}
                        ],
                    },
                },
            ]
            jsonl.write_text(
                "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
            )
            checked, errors = verifier.verify_jsonl_fixtures(PROTO_ROOT, jsonl)
            self.assertEqual(checked, 2)
            self.assertEqual(errors, [])

            # Inject a bad record and verify failure.
            records.append(
                {
                    "rpc": "codewire.v1.EnvironmentService/CreateEnvironment",
                    "payload": {
                        "orgId": "org-1",
                        "isolationTier": "standard",
                        "cpuMillicores": 2000,
                    },
                }
            )
            jsonl.write_text(
                "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
            )
            checked, errors = verifier.verify_jsonl_fixtures(PROTO_ROOT, jsonl)
            self.assertEqual(checked, 3)
            self.assertTrue(any("reserved field 'cpuMillicores'" in e for e in errors), errors)
            self.assertTrue(any("invalid enum literal 'standard'" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main(verbosity=2)
