from __future__ import annotations

import fnmatch
import importlib.util
import io
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock


PLANNER_PATH = Path(__file__).parents[1] / "planner.py"
SELECTOR_PATH = PLANNER_PATH.parents[1] / "select" / "select-verification.sh"
SPEC = importlib.util.spec_from_file_location("codewire_ci_planner", PLANNER_PATH)
assert SPEC and SPEC.loader
planner = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = planner
SPEC.loader.exec_module(planner)
PRODUCTION_GRAPH = json.loads(
    (PLANNER_PATH.parent / "artifact-graph.json").read_text()
)
WORKSPACE_VERIFICATION_SPEC = PRODUCTION_GRAPH["artifacts"]["workspace_image_verification"]
CW_RUNTIME_ASSET_SPEC = PRODUCTION_GRAPH["artifacts"]["cw_runtime_image_asset"]
DEV_ACCEPTANCE_HARNESS_SPEC = PRODUCTION_GRAPH["artifacts"]["dev_acceptance_harness"]
DAEMON_IMAGE_SPEC = PRODUCTION_GRAPH["artifacts"]["daemon_image"]
WORKSPACE_IMAGE_SPEC = PRODUCTION_GRAPH["artifacts"]["workspace_image"]
# The only file the workspace pin bot changes.
WORKSPACE_PIN = "crates/codewire-workspace-image/src/pin.rs"
# The image build drivers and the planned images each one builds.
IMAGE_BUILD_DRIVERS = {
    "scripts/ci/images/build-push-image.sh": ("daemon_image", "workspace_image"),
    "scripts/ci/images/build-push-runtime-images.sh": ("daemon_image", "workspace_image"),
    "scripts/ci/images/build-support-platform.sh": ("workspace_image",),
    # The contract verifies the exact image; it builds nothing (owner, 2026-11-12, #3013).
    "scripts/ci/images/run-workspace-contract-on-image.sh": ("workspace_image_verification",),
}
CREDENTIAL_ACCEPTANCE_PATHS = (
    "scripts/runtime/dev/provider-anthropic-output.py",
    "scripts/runtime/dev/provider-anthropic-smoke.sh",
    "scripts/runtime/dev/provider-anthropic-workload.sh",
    "scripts/runtime/dev/provider-codex-output.py",
    "scripts/runtime/dev/provider-codex-smoke.sh",
    "scripts/runtime/dev/provider-codex-workload.sh",
    "scripts/runtime/dev/provider-openai-smoke.sh",
    "scripts/runtime/dev/provider-openai-workload.py",
    "scripts/runtime/dev/smoke-local-platform-sources.sh",
    "scripts/runtime/tests/test-local-platform-sources-smoke.sh",
    "scripts/runtime/tests/test-provider-anthropic-smoke.sh",
    "scripts/runtime/tests/test-provider-anthropic-workload.py",
    "scripts/runtime/tests/test-provider-codex-smoke.sh",
    "scripts/runtime/tests/test-provider-codex-workload.py",
    "scripts/runtime/tests/test-provider-openai-smoke.sh",
    "scripts/runtime/tests/test-provider-openai-workload.py",
    "scripts/runtime/tests/test-secrets-credentials-acceptance-runner.sh",
)


def fixture_cargo_metadata(tree: Path, manifest: Path, _cargo_env: dict[str, str]) -> dict:
    """Small deterministic Cargo-metadata model for this synthetic fixture.

    Production planning still invokes isolated Cargo.  The fixture's package
    grammar is intentionally narrow and is checked against one real Cargo
    metadata invocation below; it avoids making every unit case a cold Cargo
    subprocess test on CI.
    """
    root_document = tomllib.loads((tree / "Cargo.toml").read_text())
    relative_manifest = manifest.resolve().relative_to(tree.resolve()).as_posix()
    if relative_manifest == "Cargo.toml":
        manifests = [f"{member}/Cargo.toml" for member in root_document["workspace"]["members"]]
    else:
        manifests = [relative_manifest]

    def dependencies(document: dict, package_manifest: Path) -> list[dict]:
        result: list[dict] = []
        sections = [("dependencies", None), ("build-dependencies", "build"), ("dev-dependencies", "dev")]
        for section, kind in sections:
            for name, spec in document.get(section, {}).items():
                detail = spec if isinstance(spec, dict) else {}
                path = detail.get("path")
                result.append({"name": detail.get("package", name), "path": str((package_manifest.parent / path).resolve()) if path else None, "req": "*" if path else detail.get("version", "*"), "kind": kind, "rename": name if detail.get("package") else None, "optional": bool(detail.get("optional")), "uses_default_features": detail.get("default-features", True), "features": detail.get("features", []), "target": None})
        for target, table in document.get("target", {}).items():
            for name, spec in table.get("dependencies", {}).items():
                detail = spec if isinstance(spec, dict) else {}
                path = detail.get("path")
                result.append({"name": detail.get("package", name), "path": str((package_manifest.parent / path).resolve()) if path else None, "req": "*" if path else detail.get("version", "*"), "kind": None, "rename": name if detail.get("package") else None, "optional": bool(detail.get("optional")), "uses_default_features": detail.get("default-features", True), "features": detail.get("features", []), "target": target})
        return result

    packages = []
    for relative in manifests:
        package_manifest = tree / relative
        document = tomllib.loads(package_manifest.read_text())
        package = document["package"]
        package_root = package_manifest.parent
        targets = []
        if (package_root / "src/lib.rs").is_file():
            targets.append({"name": package["name"].replace("-", "_"), "kind": ["lib"], "crate_types": ["lib"], "src_path": str(package_root / "src/lib.rs"), "edition": package.get("edition"), "required-features": []})
        if (package_root / "src/main.rs").is_file():
            targets.append({"name": package["name"], "kind": ["bin"], "crate_types": ["bin"], "src_path": str(package_root / "src/main.rs"), "edition": package.get("edition"), "required-features": []})
        build_path = package_root / package.get("build", "build.rs")
        if build_path.is_file():
            targets.append({"name": "build-script-build", "kind": ["custom-build"], "crate_types": ["bin"], "src_path": str(build_path), "edition": package.get("edition"), "required-features": []})
        packages.append({"name": package["name"], "version": package["version"], "edition": package.get("edition"), "authors": package.get("authors", []), "license": package.get("license"), "license_file": package.get("license-file"), "description": package.get("description"), "homepage": package.get("homepage"), "documentation": package.get("documentation"), "repository": package.get("repository"), "readme": package.get("readme"), "keywords": package.get("keywords", []), "categories": package.get("categories", []), "rust_version": package.get("rust-version"), "links": package.get("links"), "default_run": package.get("default-run"), "metadata": package.get("metadata"), "manifest_path": str(package_manifest), "dependencies": dependencies(document, package_manifest), "targets": targets, "features": document.get("features", {})})
    for package in packages:
        package["id"] = f"{package['name']} 0.1.0 (path+file://fixture)"
    return {
        "packages": packages,
        "workspace_members": [package["id"] for package in packages],
    }


def run(argv: list[str], cwd: Path) -> str:
    if argv and argv[0] == "git":
        # Synthetic planner repositories have no maintenance daemon lifetime.
        # Keep ordinary Git behavior while their owner reaps every child.
        argv = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *argv[1:]]
    completed = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, check=False)
    if completed.returncode:
        raise AssertionError(f"command failed: {argv}\n{completed.stderr}")
    return completed.stdout.strip()


def select_capabilities(paths: list[str]) -> dict[str, str]:
    with tempfile.TemporaryDirectory(prefix="codewire-selector-boundary-") as temporary:
        path_file = Path(temporary) / "paths"
        path_file.write_text("\n".join(paths) + "\n")
        env = os.environ.copy()
        env.pop("GITHUB_OUTPUT", None)
        env.pop("GITHUB_EVENT_PATH", None)
        env.update(
            {
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_REF": "refs/pull/fixture/head",
                "KIND_E2E_OPT_IN": "false",
            }
        )
        completed = subprocess.run(
            [str(SELECTOR_PATH), str(path_file)],
            cwd=PLANNER_PATH.parents[3],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        if completed.returncode:
            raise AssertionError(f"selector failed:\n{completed.stderr}")
        return dict(line.split("=", 1) for line in completed.stdout.splitlines())


class FixtureRepository:
    def __init__(self, root: Path):
        self.root = root
        self._write_policy()
        self._write_workspace()
        run(["git", "init", "-q"], root)
        run(["git", "config", "maintenance.auto", "false"], root)
        run(["git", "config", "gc.auto", "0"], root)
        run(["git", "config", "user.name", "CI fixture"], root)
        run(["git", "config", "user.email", "ci-fixture@codewire.invalid"], root)
        # Fixture commits are planner inputs, not a signing-path test.  Keep
        # them hermetic when a developer workstation enables commit signing.
        run(["git", "config", "commit.gpgsign", "false"], root)
        self.base = self.commit("fixture baseline")

    def write(self, relative: str, content: str, mode: int | None = None) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        if mode is not None:
            path.chmod(mode)

    def _write_policy(self) -> None:
        policy_root = self.root / "scripts/ci/plan"
        policy_root.mkdir(parents=True)
        shutil.copy2(PLANNER_PATH, policy_root / "planner.py")
        shutil.copy2(PLANNER_PATH.parent / "apply-deploy-plan.py", policy_root / "apply-deploy-plan.py")
        shutil.copy2(PLANNER_PATH.parent / "apply-support-plan.py", policy_root / "apply-support-plan.py")
        deploy_root = self.root / "scripts/ci/deploy"
        deploy_root.mkdir(parents=True)
        shutil.copy2(
            PLANNER_PATH.parents[1] / "deploy" / "resolve-deployed-source.sh",
            deploy_root / "resolve-deployed-source.sh",
        )
        images_root = self.root / "scripts/ci/images"
        images_root.mkdir(parents=True)
        shutil.copy2(
            PLANNER_PATH.parents[1] / "images" / "resolve-published-support-pair.sh",
            images_root / "resolve-published-support-pair.sh",
        )
        workflow_root = self.root / ".gitea/workflows"
        workflow_root.mkdir(parents=True)
        shutil.copy2(
            PLANNER_PATH.parents[3] / ".gitea" / "workflows" / "support-images.yaml",
            workflow_root / "support-images.yaml",
        )
        shutil.copy2(
            PLANNER_PATH.parents[3] / ".gitea" / "workflows" / "deploy-dev.yaml",
            workflow_root / "deploy-dev.yaml",
        )
        graph = {
            "schema": "codewire.ci-artifact-graph/v1",
            "policy_files": [
                ".gitea/workflows/deploy-dev.yaml",
                ".gitea/workflows/support-images.yaml",
                "scripts/ci/deploy/resolve-deployed-source.sh",
                "scripts/ci/images/resolve-published-support-pair.sh",
                "scripts/ci/plan/apply-deploy-plan.py",
                "scripts/ci/plan/apply-support-plan.py",
                "scripts/ci/plan/artifact-graph.json",
                "scripts/ci/plan/planner.py",
            ],
            "non_artifact_inputs": list(PRODUCTION_GRAPH["non_artifact_inputs"]),
            "artifacts": {
                "dev_release_tree": {
                    "kind": "file-set",
                    "inputs": ["deployments/k8s/**"],
                },
                "dev_acceptance_harness": DEV_ACCEPTANCE_HARNESS_SPEC,
                "cw_cli_release_assets": {
                    "kind": "rust-package",
                    "manifest": "Cargo.toml",
                    "package": "cli-bin",
                    "lockfile": "Cargo.lock",
                    "profiles": ["release"],
                    "release_targets": ["one", "two", "three", "four"],
                    "package_inputs": {"core": ["generated/descriptor.bin"]},
                    "explicit_inputs": ["scripts/ci/release/package-cli.sh"],
                },
                "desktop_package": {
                    "kind": "rust-package",
                    "manifest": "desktop/Cargo.toml",
                    "package": "desktop",
                    "lockfile": "desktop/Cargo.lock",
                    "profiles": ["release"],
                    "release_targets": ["host"],
                    "package_inputs": {"core": ["generated/descriptor.bin"]},
                    "explicit_inputs": ["desktop/LICENSE"],
                },
                "workspace_cw_binary": {
                    "kind": "rust-package",
                    "manifest": "Cargo.toml",
                    "package": "cli-bin",
                    "lockfile": "Cargo.lock",
                    "profiles": ["release"],
                    "release_targets": ["host"],
                    "package_inputs": {"core": ["generated/descriptor.bin"]},
                    "explicit_inputs": [],
                },
                "cw_runtime_image_asset": CW_RUNTIME_ASSET_SPEC,
                "rust_cache_cli": {
                    "kind": "rust-cache",
                    "manifest": "Cargo.toml",
                    "packages": ["cli-bin"],
                    "lockfile": "Cargo.lock",
                    "profiles": ["release"],
                    "targets": ["host"],
                    "features": ["default"],
                    "dependency_kinds": ["normal", "build"],
                    "runner_pool": "generic",
                    "warm_mode": "fixture",
                    "max_bytes": 4294967296,
                    "compatibility_inputs": ["generated/descriptor.bin"],
                    "tool_inputs": {"cache_format": "v1"},
                },
                "rust_cache_workspace": {
                    "kind": "rust-cache",
                    "manifest": "Cargo.toml",
                    "packages": "workspace",
                    "lockfile": "Cargo.lock",
                    "profiles": ["release"],
                    "targets": ["host"],
                    "features": ["default"],
                    "dependency_kinds": ["normal", "build", "dev"],
                    "runner_pool": "generic",
                    "warm_mode": "fixture-workspace",
                    "max_bytes": 4294967296,
                    "compatibility_inputs": ["generated/descriptor.bin"],
                    "tool_inputs": {"cache_format": "v1"},
                },
                "dashboard_image": {
                    "kind": "file-set",
                    "inputs": [
                        ".dockerignore",
                        "Cargo.toml",
                        "Cargo.lock",
                        "LICENSE",
                        "apps/cli/install.sh",
                        "apps/dashboard/Dockerfile",
                        "apps/dashboard/runtime-inventory.json",
                        "apps/docs/zola/**",
                        "crates/**",
                        "libs/daemon-proto/**",
                        "packages/codewire-design/**",
                        "proto/**",
                    ],
                },
                "daemon_image": DAEMON_IMAGE_SPEC,
                "derp_image": {
                    "kind": "file-set",
                    "inputs": [
                        "crates/codewire-derp/**",
                        "crates/codewire-netstack/**",
                        "crates/codewire-proto/**",
                        "crates/codewire-tailnet/**",
                        "deployments/docker/derp.Cargo.lock",
                        "deployments/docker/derp.Cargo.toml",
                        "deployments/docker/derp.Dockerfile",
                        "deployments/docker/derp.Dockerfile.dockerignore",
                        "proto/**",
                    ],
                },
                "services_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.toml",
                        "Cargo.lock",
                        "crates/**",
                        "deployments/docker/services.Dockerfile",
                        "deployments/docker/services.Dockerfile.dockerignore",
                        "libs/daemon-proto/**",
                        "proto/**",
                    ],
                },
                "mesh_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.toml",
                        "Cargo.lock",
                        "crates/**",
                        "deployments/docker/mesh.Dockerfile",
                        "deployments/docker/mesh.Dockerfile.dockerignore",
                        "proto/**",
                    ],
                },
                "egress_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.toml",
                        "Cargo.lock",
                        "crates/**",
                        "deployments/docker/egress.Dockerfile",
                        "deployments/docker/egress.Dockerfile.dockerignore",
                        "proto/**",
                    ],
                },
                "pod_runtime_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.toml",
                        "Cargo.lock",
                        "crates/**",
                        "proto/**",
                    ],
                },
                "kvm_device_plugin_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.toml",
                        "Cargo.lock",
                        "crates/**",
                    ],
                },
                "metal_worker_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.toml",
                        "Cargo.lock",
                        "crates/**",
                    ],
                },
                "trustee_custody_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.toml",
                        "Cargo.lock",
                        "crates/**",
                    ],
                },
                "workspace_disk_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.toml",
                        "Cargo.lock",
                        "crates/**",
                    ],
                },
                "base_image": {
                    "kind": "file-set",
                    "inputs": ["images/base/**"],
                },
                "confidential_probe_image": {
                    "kind": "file-set",
                    "inputs": ["images/confidential-probe/**"],
                },
                "confidential_workspace_acceptance_contract": {
                    "kind": "file-set",
                    "inputs": [
                        "deployments/k8s/orchestration/deployment.yaml",
                        "deployments/k8s/runtime-profiles/confidential/**",
                        "deployments/k8s/runtime-profiles/confidential-smoke/**",
                        "scripts/runtime/confidential/**",
                    ],
                },
                "workspace_image_verification": WORKSPACE_VERIFICATION_SPEC,
                "workspace_image": WORKSPACE_IMAGE_SPEC,
            },
        }
        self.write("scripts/ci/plan/artifact-graph.json", json.dumps(graph, sort_keys=True, indent=2) + "\n")

    def _write_workspace(self) -> None:
        self.write("rust-toolchain.toml", (PLANNER_PATH.parents[3] / "rust-toolchain.toml").read_text())
        self.write(
            "deployments/k8s/base/runtime-profile.yaml",
            "apiVersion: v1\nkind: ConfigMap\n",
        )
        self.write(
            "deployments/k8s/orchestration/deployment.yaml",
            "apiVersion: apps/v1\nkind: Deployment\n",
        )
        self.write(
            "deployments/k8s/runtime-profiles/confidential/coco-support-images.lock.json",
            "{}\n",
        )
        self.write(
            "deployments/k8s/runtime-profiles/confidential-smoke/kustomization.yaml",
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n",
        )
        self.write(
            "scripts/runtime/confidential/smoke-dev-confidential-snp.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            0o755,
        )
        self.write(
            "Cargo.toml",
            """[workspace]
members = ["cli", "core", "build-helper", "optional-helper", "target-helper", "billing", "admin-proto", "unrelated"]
exclude = ["desktop"]
resolver = "2"

[profile.release]
lto = true
""",
        )
        self.write(
            "cli/Cargo.toml",
            """[package]
name = "cli-bin"
version = "0.1.0"
edition = "2021"
build = "build.rs"

[dependencies]
renamed-core = { package = "core", path = "../core" }
optional-helper = { path = "../optional-helper", optional = true }

[features]
optional-feature = ["dep:optional-helper"]

[target.'cfg(unix)'.dependencies]
target-helper = { path = "../target-helper" }

[build-dependencies]
build-helper = { path = "../build-helper" }

[dev-dependencies]
unrelated = { path = "../unrelated" }
""",
        )
        self.write("cli/src/main.rs", "fn main() { renamed_core::run(); }\n")
        self.write("cli/build.rs", "fn main() {}\n")
        self.write("cli/tests/cli.rs", "#[test] fn smoke() {}\n")
        self.write(
            "core/Cargo.toml",
            """[package]
name = "core"
version = "0.1.0"
edition = "2021"
readme = "README.md"
""",
        )
        self.write("core/src/lib.rs", "pub fn run() {}\n")
        self.write("core/README.md", "# Fixture core\n")
        self.write(
            "build-helper/Cargo.toml",
            """[package]
name = "build-helper"
version = "0.1.0"
edition = "2021"
""",
        )
        self.write("build-helper/src/lib.rs", "pub fn emit() {}\n")
        self.write(
            "optional-helper/Cargo.toml",
            """[package]
name = "optional-helper"
version = "0.1.0"
edition = "2021"
""",
        )
        self.write("optional-helper/src/lib.rs", "pub fn optional() {}\n")
        self.write(
            "target-helper/Cargo.toml",
            """[package]
name = "target-helper"
version = "0.1.0"
edition = "2021"
""",
        )
        self.write("target-helper/src/lib.rs", "pub fn target() {}\n")
        self.write(
            "admin-proto/Cargo.toml",
            """[package]
name = "admin-proto"
version = "0.1.0"
edition = "2021"
""",
        )
        self.write("admin-proto/src/lib.rs", "pub fn admin_contract() {}\n")
        self.write(
            "billing/Cargo.toml",
            """[package]
name = "billing"
version = "0.1.0"
edition = "2021"

[dependencies]
admin-proto = { path = "../admin-proto" }
""",
        )
        self.write("billing/src/lib.rs", "pub fn bill() { admin_proto::admin_contract(); }\n")
        self.write(
            "unrelated/Cargo.toml",
            """[package]
name = "unrelated"
version = "0.1.0"
edition = "2021"
""",
        )
        self.write("unrelated/src/lib.rs", "pub fn unrelated() {}\n")
        self.write(
            "Cargo.lock",
            """# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "admin-proto"
version = "0.1.0"

[[package]]
name = "billing"
version = "0.1.0"
dependencies = ["admin-proto"]

[[package]]
name = "build-helper"
version = "0.1.0"

[[package]]
name = "cli-bin"
version = "0.1.0"
dependencies = [
 "build-helper",
 "core",
 "optional-helper",
 "target-helper",
 "unrelated",
]

[[package]]
name = "core"
version = "0.1.0"

[[package]]
name = "optional-helper"
version = "0.1.0"

[[package]]
name = "target-helper"
version = "0.1.0"

[[package]]
name = "unrelated"
version = "0.1.0"
""",
        )
        self.write(
            "desktop/Cargo.toml",
            """[package]
name = "desktop"
version = "0.1.0"
edition = "2021"

[dependencies]
core = { path = "../core" }

[profile.release]
strip = true
""",
        )
        self.write("desktop/src/main.rs", "fn main() { core::run(); }\n")
        self.write("desktop/LICENSE", "fixture license\n")
        self.write(
            "desktop/Cargo.lock",
            """# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "core"
version = "0.1.0"

[[package]]
name = "desktop"
version = "0.1.0"
dependencies = ["core"]
""",
        )
        self.write("generated/descriptor.bin", "descriptor-v1\n")
        self.write("scripts/ci/release/package-cli.sh", "#!/bin/sh\nexit 0\n", 0o755)
        self.write(".dockerignore", "target\n")
        self.write("LICENSE", "fixture license\n")
        self.write("apps/cli/install.sh", "#!/bin/sh\nexit 0\n", 0o755)
        self.write("apps/dashboard/Dockerfile", "FROM fixture-dashboard@sha256:one\n")
        self.write("apps/dashboard/runtime-inventory.json", "{}\n")
        self.write("apps/dashboard/README.md", "unrelated app\n")
        self.write("apps/docs/zola/content/_index.md", "fixture docs\n")
        self.write("crates/codewire-derp/src/lib.rs", "pub fn derp() {}\n")
        self.write("crates/codewire-netstack/src/lib.rs", "pub fn netstack() {}\n")
        self.write("crates/codewire-proto/src/lib.rs", "pub fn proto() {}\n")
        self.write("crates/codewire-tailnet/src/lib.rs", "pub fn tailnet() {}\n")
        self.write("crates/unrelated/src/lib.rs", "pub fn runtime_unrelated() {}\n")
        self.write("libs/daemon-proto/proto/gateway.proto", "syntax = \"proto3\";\n")
        self.write("libs/sdk-go/environment.go", "package codewire\n")
        self.write("packages/codewire-design/styles.css", ":root {}\n")
        self.write("proto/codewire/v1/api.proto", "syntax = \"proto3\";\n")
        # The root manifest's [patch] stand-in, a daemon image input (#3980).
        self.write("third_party/sqlx-sqlite-unused/Cargo.toml", "[package]\n")
        for family in ("daemon", "derp", "services", "mesh", "egress"):
            self.write(
                f"deployments/docker/{family}.Dockerfile",
                f"FROM fixture-{family}@sha256:one\n",
            )
            self.write(
                f"deployments/docker/{family}.Dockerfile.dockerignore",
                "*\n!fixture\n",
            )
        for family in ("derp",):
            self.write(f"deployments/docker/{family}.Cargo.toml", "[workspace]\n")
            self.write(f"deployments/docker/{family}.Cargo.lock", "version = 4\n")
        self.write("images/base/Dockerfile", "FROM fixture-base@sha256:base\n")
        self.write("images/base/entrypoint.sh", "#!/bin/sh\nexec \"$@\"\n", 0o755)
        self.write("images/confidential-probe/Dockerfile", "FROM fixture-probe@sha256:probe\n")
        self.write("images/workspace/Dockerfile", "FROM ${BASE_IMAGE_REF}\n")
        for path in WORKSPACE_VERIFICATION_SPEC["inputs"]:
            if "*" not in path and not (self.root / path).exists():
                self.write(path, "# Synthetic workspace verification input\n")
        for pattern in CW_RUNTIME_ASSET_SPEC["inputs"]:
            if pattern.endswith("/**"):
                self.write(pattern[:-3] + "/synthetic-input", "Synthetic identity input\n")
            elif "*" not in pattern and not (self.root / pattern).exists():
                self.write(pattern, "Synthetic identity input\n")
        for path in DEV_ACCEPTANCE_HARNESS_SPEC["inputs"]:
            if "*" not in path and not (self.root / path).exists():
                self.write(path, "# Synthetic Dev acceptance harness input\n")
        for path in DAEMON_IMAGE_SPEC["inputs"] + WORKSPACE_IMAGE_SPEC["inputs"]:
            if "*" not in path and not (self.root / path).exists():
                self.write(path, "# Synthetic image build input\n")
        # Ordinary repository scripts no artifact lists: a developer tool, a
        # CI self-test and the shared pre-push hook.
        self.write("scripts/dev/fixture-tool.py", "print('fixture')\n", 0o755)
        self.write("scripts/ci/tests/test-fixture-tool.sh", "#!/bin/sh\nexit 0\n", 0o755)
        self.write(".githooks/pre-push", "#!/bin/sh\nexit 0\n", 0o755)

    def commit(self, message: str) -> str:
        run(["git", "add", "-A"], self.root)
        run(["git", "commit", "-q", "-m", message], self.root)
        return run(["git", "rev-parse", "HEAD"], self.root)

    def add_workspace_pin_crate(self) -> str:
        """Model the workspace image pin crate, which cw compiles, as the new base."""
        self.write(
            "crates/codewire-workspace-image/Cargo.toml",
            '[package]\nname = "codewire-workspace-image"\nversion = "0.1.0"\n'
            'edition = "2021"\n',
        )
        self.write("crates/codewire-workspace-image/src/lib.rs", "pub mod pin;\n")
        self.write(WORKSPACE_PIN, 'pub const WORKSPACE_IMAGE: &str = "workspace@sha256:one";\n')
        workspace = (self.root / "Cargo.toml").read_text()
        self.write(
            "Cargo.toml",
            workspace.replace('"unrelated"]', '"unrelated", "crates/codewire-workspace-image"]'),
        )
        cli = (self.root / "cli/Cargo.toml").read_text()
        self.write(
            "cli/Cargo.toml",
            cli.replace(
                "[features]",
                'codewire-workspace-image = { path = "../crates/codewire-workspace-image" }\n\n'
                "[features]",
            ),
        )
        lockfile = (self.root / "Cargo.lock").read_text()
        self.write(
            "Cargo.lock",
            lockfile.replace(' "build-helper",\n', ' "build-helper",\n "codewire-workspace-image",\n')
            .replace(
                '[[package]]\nname = "core"',
                '[[package]]\nname = "codewire-workspace-image"\nversion = "0.1.0"\n\n'
                '[[package]]\nname = "core"',
            ),
        )
        self.base = self.commit("cw compiles the workspace pin")
        return self.base

    def change(self, relative: str, content: str, message: str = "fixture change") -> str:
        self.write(relative, content)
        return self.commit(message)

    def plan(self, head: str | None = None) -> dict:
        with mock.patch.object(planner, "cargo_metadata", side_effect=fixture_cargo_metadata):
            return planner.plan(self.root, self.base, head or "HEAD", self.base)

    def support_candidate(
        self,
        source: str,
        *,
        base_source: str | None = None,
        workspace_source: str | None = None,
        retrieval_valid: bool = True,
        base_digest: str = "sha256:" + "1" * 64,
        workspace_digest: str = "sha256:" + "2" * 64,
        tag: str = "latest",
    ) -> Path:
        path = self.root / ".support-candidate.json"
        path.write_text(
            json.dumps(
                {
                    "schema": planner.SUPPORT_CANDIDATE_SCHEMA,
                    "retrieval": {
                        "valid": retrieval_valid,
                        "reasons": [] if retrieval_valid else ["workspace_registry_lookup_failed"],
                    },
                    "images": {
                        "base": {
                            "repository": "ghcr.io/codewiresh/base",
                            "tag": tag,
                            "digest": base_digest,
                            "revision": base_source or source,
                        },
                        "workspace": {
                            "repository": "ghcr.io/codewiresh/workspace",
                            "tag": tag,
                            "digest": workspace_digest,
                            "revision": workspace_source or source,
                        },
                    },
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
        return path

    def support_plan(self, candidate: Path, head: str | None = None) -> dict:
        exact_head = head or run(["git", "rev-parse", "HEAD"], self.root)
        with mock.patch.object(planner, "cargo_metadata", side_effect=fixture_cargo_metadata):
            return planner.plan(self.root, exact_head, exact_head, exact_head, candidate)

    def deployed_source_candidate(
        self,
        source: str,
        head: str,
        *,
        retrieval_valid: bool = True,
        target_repository: str = "codewire/codewire",
        source_repository: str = "codewire/codewire",
    ) -> Path:
        path = self.root / ".deployed-source-candidate.json"
        path.write_text(
            json.dumps(
                {
                    "schema": planner.DEPLOYED_SOURCE_CANDIDATE_SCHEMA,
                    "retrieval": {
                        "valid": retrieval_valid,
                        "reasons": [] if retrieval_valid else ["api_unavailable"],
                    },
                    "target": {
                        "repository": target_repository,
                        "head_sha": head,
                    },
                    "release": {
                        "repository": "codewire/deploy",
                        "path": "environments/dev/release.json",
                        "ref": "main",
                    },
                    "source": {
                        "repository": source_repository,
                        "sha": source,
                    },
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
        return path

    def deployed_source_plan(self, candidate: Path, head: str | None = None) -> dict:
        exact_head = head or run(["git", "rev-parse", "HEAD"], self.root)
        with mock.patch.object(planner, "cargo_metadata", side_effect=fixture_cargo_metadata):
            return planner.plan(
                self.root,
                exact_head,
                exact_head,
                trusted_policy_revision=exact_head,
                deployed_source_candidate=candidate,
            )


class RustTestOnlySourceTests(unittest.TestCase):
    """planner.rust_test_only_sources: the syntactic proof fails closed (#3194)."""

    def sources_of(self, files: dict[str, str]) -> frozenset[str]:
        with tempfile.TemporaryDirectory(prefix="codewire-test-only-") as temporary:
            root = Path(temporary)
            for relative, content in files.items():
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                (root / relative).write_text(content)
            return planner.TreeIndex(root).test_only_sources()

    def test_declarations_decide(self) -> None:
        found = self.sources_of({
            "crates/a/src/lib.rs": (
                "mod prod;\n"
                "#[cfg(test)]\nmod unit_tests;\n"
                "#[cfg(all(test, target_os = \"linux\"))] mod linux_tests;\n"
                "#[cfg(not(test))]\nmod not_tests;\n"
                "#[cfg(any(test, feature = \"x\"))]\nmod any_tests;\n"
                "#[cfg(test)]\n#[path = \"elsewhere/path_tests.rs\"]\nmod path_tests;\n"
                "#[path = \"elsewhere/shipped.rs\"]\nmod shipped;\n"
                "#[cfg(test)]\nmod suite {\n    mod nested;\n}\n"
                "#[cfg(test)]\nmod twice;\n"
            ),
            "crates/a/src/prod.rs": "#[cfg(test)]\nmod tests;\npub mod child;\n",
            "crates/a/src/prod/tests.rs": "",
            "crates/a/src/prod/child.rs": "",
            "crates/a/src/unit_tests.rs": "mod helpers;\n",
            "crates/a/src/unit_tests/helpers.rs": "",
            "crates/a/src/linux_tests.rs": "",
            "crates/a/src/not_tests.rs": "",
            "crates/a/src/any_tests.rs": "",
            "crates/a/src/elsewhere/path_tests.rs": "",
            "crates/a/src/elsewhere/shipped.rs": "",
            "crates/a/src/suite/nested.rs": "",
            "crates/a/src/twice.rs": "",
            "crates/a/src/included.rs": "",
            "crates/a/src/bin/tool.rs": "#[cfg(test)]\nmod included;\nconst X: &str = include_str!(\"../included.rs\");\n",
            "crates/a/src/other.rs": "#[cfg(test)]\nmod twice;\n",
            "crates/codewire-credential-service/src/lib.rs": "#[cfg(test)]\nmod tests;\n",
            "crates/codewire-credential-service/src/tests.rs": "",
        })
        self.assertEqual(sorted(found), [
            "crates/a/src/elsewhere/path_tests.rs",
            "crates/a/src/linux_tests.rs",
            "crates/a/src/prod/tests.rs",
            "crates/a/src/suite/nested.rs",
            "crates/a/src/twice.rs",
            "crates/a/src/unit_tests.rs",
            "crates/a/src/unit_tests/helpers.rs",
        ])

    def test_a_production_declaration_beside_a_test_one_keeps_the_file(self) -> None:
        found = self.sources_of({
            "crates/a/src/lib.rs": "#[cfg(test)]\nmod shared;\n#[cfg(not(test))]\nmod shared;\n",
            "crates/a/src/shared.rs": "",
        })
        self.assertEqual(found, frozenset())

    def test_dual_root_crate_excludes_test_only_top_level_modules_and_fails_closed(self) -> None:
        found = self.sources_of({
            "crates/dual/Cargo.toml": '[package]\nname = "dual"\nversion = "0.1.0"\n',
            "crates/dual/src/lib.rs": (
                "#[cfg(test)]\nmod lib_only_tests;\n"
                "#[cfg(test)]\nmod shared_with_main;\n"
                "#[cfg(test)]\nmod both_cfg_tests;\n"
                "mod prod;\n"
            ),
            "crates/dual/src/main.rs": (
                "mod shared_with_main;\n"
                "#[cfg(test)]\nmod both_cfg_tests;\n"
                "fn main() {}\n"
            ),
            "crates/dual/src/lib_only_tests.rs": "mod helper;\n",
            "crates/dual/src/lib_only_tests/helper.rs": "",
            "crates/dual/src/shared_with_main.rs": "",
            "crates/dual/src/both_cfg_tests.rs": "",
            "crates/dual/src/prod.rs": "",
        })
        self.assertEqual(sorted(found), [
            "crates/dual/src/both_cfg_tests.rs",
            "crates/dual/src/lib_only_tests.rs",
            "crates/dual/src/lib_only_tests/helper.rs",
        ])

    def test_integration_tests_dir_exclusion_and_fail_closed_guards(self) -> None:
        found = self.sources_of({
            # Normal package: pure integration tests + test-only-included fixture excluded,
            # while production-included fixture and exempt-crate #[path] subtree stay.
            "crates/a/Cargo.toml": '[package]\nname = "a"\nversion = "0.1.0"\n',
            "crates/a/src/lib.rs": (
                "#[cfg(test)]\nmod unit_tests;\n"
                'const PROD_SQL: &str = include_str!("../tests/data/prod_included.sql");\n'
                '#[path = "../tests/non_test_path.rs"]\nmod non_test_path;\n'
            ),
            "crates/a/src/unit_tests.rs": (
                'const TEST_FIXTURE: &str = include_str!("../tests/fixtures/test_only.json");\n'
            ),
            "crates/a/tests/integration.rs": "#[test] fn it_works() {}\n",
            "crates/a/tests/common/mod.rs": "pub fn helper() {}\n",
            "crates/a/tests/fixtures/test_only.json": "{}\n",
            "crates/a/tests/data/prod_included.sql": "SELECT 1;\n",
            "crates/a/tests/non_test_path.rs": "pub fn used_in_prod() {}\n",
            # Cross-crate #[path] from TEST_BINARY_PACKAGE_DIRECTORIES keeps target + submodules.
            "crates/b/Cargo.toml": '[package]\nname = "b"\nversion = "0.1.0"\n',
            "crates/b/src/lib.rs": "",
            "crates/b/tests/pure.rs": "#[test] fn pure() {}\n",
            "crates/b/tests/support/mod.rs": "pub mod child;\n",
            "crates/b/tests/support/child.rs": "pub fn helper() {}\n",
            "crates/codewire-credential-service/Cargo.toml": (
                '[package]\nname = "codewire-credential-service"\nversion = "0.1.0"\n'
            ),
            "crates/codewire-credential-service/src/lib.rs": (
                '#[cfg(test)]\n#[path = "../../b/tests/support/mod.rs"]\nmod shared_support;\n'
            ),
            "crates/codewire-credential-service/tests/cred_it.rs": "#[test] fn c() {}\n",
            # Cargo.toml pointing a [[bin]] into tests/ fails closed for that package.
            "crates/bin_in_tests/Cargo.toml": (
                '[package]\nname = "bin_in_tests"\nversion = "0.1.0"\n'
                '[[bin]]\nname = "tool"\npath = "tests/tool.rs"\n'
            ),
            "crates/bin_in_tests/src/lib.rs": "",
            "crates/bin_in_tests/tests/tool.rs": "fn main() {}\n",
            "crates/bin_in_tests/tests/other.rs": "#[test] fn other() {}\n",
            # Non-Rust tests/ directory (no Cargo.toml) is never excluded.
            "apps/docs/zola/tests/verify.sh": "#!/bin/sh\nexit 0\n",
        })
        self.assertEqual(sorted(found), [
            "crates/a/src/unit_tests.rs",
            "crates/a/tests/common/mod.rs",
            "crates/a/tests/fixtures/test_only.json",
            "crates/a/tests/integration.rs",
            "crates/b/tests/pure.rs",
        ])

    def test_shipped_test_binaries_are_the_listed_image_builds(self) -> None:
        # Every image build in the artifact graph that compiles a package's
        # unit tests (cargo test without --test/--doc) ships that package's
        # test modules, so the package must be exempt from the proof.
        root = PLANNER_PATH.parents[3]
        patterns = set()
        for spec in PRODUCTION_GRAPH["artifacts"].values():
            patterns.update(spec.get("inputs", []))
            patterns.update(spec.get("explicit_inputs", []))
        tracked = run(["git", "ls-files"], root).splitlines()
        sources = [path for path in tracked
                   if (path.endswith("Dockerfile") or path.endswith(".Dockerfile") or path.endswith(".sh"))
                   and any(fnmatch.fnmatchcase(path, pattern) or
                           (pattern.endswith("/**") and path.startswith(pattern[:-3] + "/"))
                           for pattern in patterns)]
        shipped = set()
        for path in sources:
            text = (root / path).read_text(encoding="utf-8", errors="replace").replace("\\\n", " ")
            for command in re.findall(r"cargo test[^\n]*", text):
                words = command.split()
                if "--test" in words or "--doc" in words or "--no-run" not in words:
                    continue
                package = words[words.index("-p") + 1] if "-p" in words else None
                self.assertIsNotNone(package, f"{path}: a unit-test build without -p")
                shipped.add(f"crates/{package}")
        self.assertEqual(sorted(shipped), sorted(planner.TEST_BINARY_PACKAGE_DIRECTORIES))


class PlannerFixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="codewire-planner-test-")
        self.repo = FixtureRepository(Path(self.temporary.name))

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def states(self, document: dict) -> tuple[str, str]:
        artifacts = document["artifacts"]
        return artifacts["cw_cli_release_assets"]["state"], artifacts["desktop_package"]["state"]

    def workspace_states(self, document: dict) -> tuple[str, str, str]:
        artifacts = document["artifacts"]
        return (
            artifacts["workspace_cw_binary"]["state"],
            artifacts["base_image"]["state"],
            artifacts["workspace_image"]["state"],
        )

    def runtime_states(self, document: dict) -> tuple[str, str, str, str, str]:
        artifacts = document["artifacts"]
        return tuple(
            artifacts[name]["state"]
            for name in (
                "dashboard_image",
                "daemon_image",
                "derp_image",
                "services_image",
                "mesh_image",
            )
        )

    def dev_release_state(self, document: dict) -> str:
        return document["artifacts"]["dev_release_tree"]["state"]

    def test_the_policy_export_holds_only_the_graph_its_files_and_the_toolchain(self) -> None:
        # The trusted policy is read for its graph, the graph's policy files and
        # the toolchain pin; exporting the whole tree cost a third of the
        # planner's time (codewire#5311).
        destination = Path(self.temporary.name) / "policy-export"
        planner.export_policy_tree(self.repo.root, self.repo.base, destination)
        exported = sorted(str(p.relative_to(destination)) for p in destination.rglob("*") if p.is_file())
        graph = json.loads((self.repo.root / planner.POLICY_GRAPH).read_text())
        wanted = {planner.POLICY_GRAPH, *graph["policy_files"]}
        if (self.repo.root / planner.POLICY_TOOLCHAIN).exists():
            wanted.add(planner.POLICY_TOOLCHAIN)
        self.assertEqual(exported, sorted(wanted))
        self.assertNotIn("Cargo.toml", exported)
        # A listed file the commit lacks is still refused, by policy_hash.
        listed = json.loads((destination / planner.POLICY_GRAPH).read_text())
        listed["policy_files"].append("scripts/ci/plan/not-there.py")
        with self.assertRaisesRegex(planner.PlannerError, "missing or not regular: scripts/ci/plan/not-there.py"):
            planner.policy_hash(destination, listed)

    def test_fixture_metadata_matches_real_cargo_for_each_artifact_root(self) -> None:
        for manifest in ("Cargo.toml", "desktop/Cargo.toml"):
            with self.subTest(manifest=manifest):
                with tempfile.TemporaryDirectory(
                    prefix="codewire-fixture-cargo-equivalence-"
                ) as temporary:
                    environment = planner.isolated_cargo_environment(
                        Path(temporary),
                        planner.trusted_rust_toolchain(PLANNER_PATH.parents[3]),
                    )
                    real = planner.discover_cargo_universe(self.repo.root, manifest, environment)
                    with mock.patch.object(planner, "cargo_metadata", side_effect=fixture_cargo_metadata):
                        modeled = planner.discover_cargo_universe(self.repo.root, manifest, environment)
                self.assertEqual(
                    {
                        key: planner.normalized_package(value, self.repo.root)
                        for key, value in real.packages.items()
                    },
                    {
                        key: planner.normalized_package(value, self.repo.root)
                        for key, value in modeled.packages.items()
                    },
                )

    def test_same_tree_is_deterministic_and_rust_artifacts_are_unaffected(self) -> None:
        first = self.repo.plan(self.repo.base)
        second = self.repo.plan(self.repo.base)
        self.assertEqual(first, second)
        self.assertEqual(self.states(first), ("unaffected", "unaffected"))
        self.assertEqual(self.workspace_states(first), ("unaffected", "unaffected", "unaffected"))
        self.assertEqual(self.runtime_states(first), ("unaffected",) * 5)
        self.assertEqual(self.dev_release_state(first), "unaffected")
        self.assertEqual(first["artifacts"]["workspace_image_verification"]["state"], "unaffected")

    def test_confidential_deployment_input_promotes_dev_without_a_workspace_build(self) -> None:
        self.repo.change(
            "deployments/k8s/runtime-profiles/confidential-smoke/job.yaml",
            "apiVersion: batch/v1\nkind: Job\n",
        )
        document = self.repo.plan()
        self.assertEqual(self.dev_release_state(document), "affected")
        self.assertEqual(
            document["artifacts"]["confidential_workspace_acceptance_contract"]["state"],
            "affected",
        )
        # The workspace image's bytes do not change; it aliases (owner, 2026-11-12, #3013).
        self.assertEqual(self.workspace_states(document), ("unaffected",) * 3)
        self.assertEqual(self.runtime_states(document), ("unaffected",) * 5)
        self.assertEqual(document["artifacts"]["workspace_image_verification"]["state"], "unaffected")

    def test_any_dev_release_input_promotes_dev_without_a_workspace_build(self) -> None:
        self.repo.change(
            "deployments/k8s/base/runtime-profile.yaml",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: changed\n",
        )
        document = self.repo.plan()
        self.assertEqual(self.dev_release_state(document), "affected")
        # The workspace image's bytes do not change; it aliases (owner, 2026-11-12, #3013).
        self.assertEqual(self.workspace_states(document), ("unaffected",) * 3)
        self.assertEqual(document["artifacts"]["workspace_image_verification"]["state"], "unaffected")

    def test_confidential_smoke_script_builds_no_image(self) -> None:
        self.repo.change(
            "scripts/runtime/confidential/smoke-dev-confidential-snp.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\nprintf smoke\\n\n",
        )
        document = self.repo.plan()
        self.assertEqual(
            document["artifacts"]["confidential_workspace_acceptance_contract"]["state"],
            "affected",
        )
        # The workspace image's bytes do not change; it aliases (owner, 2026-11-12, #3013).
        self.assertEqual(self.workspace_states(document), ("unaffected",) * 3)
        self.assertEqual(self.states(document), ("unaffected", "unaffected"))
        self.assertEqual(document["artifacts"]["workspace_image_verification"]["state"], "unaffected")

    def test_runtime_source_changes_cw_transport_identity_without_packaging_rust(self) -> None:
        self.repo.change("crates/unrelated/src/lib.rs", "pub fn runtime_only() {}\n")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("unaffected", "unaffected"))
        self.assertEqual(document["artifacts"]["workspace_image"]["state"], "affected")
        self.assertEqual(document["artifacts"]["workspace_image_verification"]["state"], "affected")
        self.assertEqual(document["artifacts"]["cw_runtime_image_asset"]["state"], "affected")

    def test_workspace_verification_owns_raw_manifest_even_when_cargo_metadata_is_unchanged(self) -> None:
        manifest = (self.repo.root / "Cargo.toml").read_text()
        self.repo.change("Cargo.toml", manifest + "\n# Changed build-context bytes\n")
        document = self.repo.plan()
        self.assertEqual(document["artifacts"]["workspace_cw_binary"]["state"], "unaffected")
        self.assertEqual(document["artifacts"]["workspace_image_verification"]["state"], "affected")

    def test_workspace_verification_build_and_contract_inputs_are_selected(self) -> None:
        for path in (
            ".dockerignore",
            "images/base/entrypoint.sh",
            "images/workspace/Dockerfile",
            "scripts/ci/images/build-local-image.sh",
            "scripts/ci/images/run-rust-build.sh",
            "scripts/ci/images/workspace-cache.sh",
            "scripts/ci/images/buildx-builder.sh",
            "scripts/ci/setup/select-untrusted-workspace-cache.sh",
            "scripts/ci/tests/test-build-local-image.sh",
            "scripts/ci/tests/test-select-untrusted-workspace-cache.sh",
            "scripts/ci/tests/test-workspace-agent-contract.sh",
            "scripts/ci/tests/test-workspace-cache.sh",
            "scripts/ci/tests/test-buildx-builder.sh",
            "scripts/ci/tests/test-workspace-image-artifact.py",
            "scripts/ci/tests/test-workspace-image-verify-workflow.sh",
            "scripts/ci/verify/rehearse-build-local-image.sh",
            "scripts/ci/verify/verify-workspace-image.sh",
            "scripts/ci/verify/workspace-agent-contract.sh",
            "scripts/ci/verify/workspace-image-artifact.py",
        ):
            with self.subTest(path=path):
                original = (self.repo.root / path).read_text()
                head = self.repo.change(path, original + "\n# Changed verification input\n")
                document = self.repo.plan()
                self.assertEqual(self.states(document), ("unaffected", "unaffected"))
                self.assertEqual(document["artifacts"]["workspace_image_verification"]["state"], "affected")
                self.repo.base = head

    def test_workspace_verification_missing_contract_fails_closed(self) -> None:
        (self.repo.root / "scripts/ci/verify/workspace-image-artifact.py").unlink()
        self.repo.commit("missing workspace identity helper")
        document = self.repo.plan()
        artifact = document["artifacts"]["workspace_image_verification"]
        self.assertEqual(artifact["state"], "unclassified")
        self.assertIn("matched no files", artifact["explanations"][0])

    def test_candidate_workspace_policy_cannot_reduce_its_own_verification(self) -> None:
        graph_path = "scripts/ci/plan/artifact-graph.json"
        graph = json.loads((self.repo.root / graph_path).read_text())
        graph["artifacts"]["workspace_image_verification"] = {
            "kind": "file-set", "inputs": ["images/workspace/**"]
        }
        self.repo.change(graph_path, json.dumps(graph, sort_keys=True, indent=2) + "\n")
        document = self.repo.plan()
        self.assertTrue(all(value["state"] == "unclassified" for value in document["artifacts"].values()))

    def test_rust_cache_identity_reuses_dependencies_but_not_changed_source(self) -> None:
        baseline = self.repo.plan(self.repo.base)["artifacts"]["rust_cache_cli"]
        head = self.repo.change(
            "cli/src/main.rs",
            "fn main() { println!(\"changed CLI source\"); }\n",
        )
        changed = self.repo.plan(head)["artifacts"]["rust_cache_cli"]
        self.assertEqual(changed["state"], "unaffected")
        self.assertEqual(changed["head_fingerprint"], baseline["head_fingerprint"])

    def test_rust_cache_identity_changes_with_the_release_profile(self) -> None:
        baseline = self.repo.plan(self.repo.base)["artifacts"]["rust_cache_cli"]
        root_manifest = (self.repo.root / "Cargo.toml").read_text()
        head = self.repo.change(
            "Cargo.toml",
            root_manifest.replace("lto = true", "lto = false"),
        )
        changed = self.repo.plan(head)["artifacts"]["rust_cache_cli"]
        self.assertEqual(changed["state"], "affected")
        self.assertNotEqual(
            changed["head_cache_fingerprint"], baseline["head_cache_fingerprint"]
        )

    def test_workspace_rust_cache_closure_contains_every_member(self) -> None:
        artifact = self.repo.plan(self.repo.base)["artifacts"]["rust_cache_workspace"]
        self.assertEqual(artifact["state"], "unaffected")
        self.assertRegex(artifact["head_cache_fingerprint"], r"^[0-9a-f]{64}$")

    def test_each_runtime_direct_input_and_cw_identity_select_its_consumers(self) -> None:
        cases = (
            ("apps/dashboard/runtime-inventory.json", '{"changed":true}\n', 0),
            ("deployments/docker/daemon.Dockerfile", "FROM changed-daemon\n", 1),
            ("deployments/docker/derp.Cargo.lock", "version = 4\n# changed\n", 2),
            (
                "deployments/docker/services.Dockerfile.dockerignore",
                "*\n!changed\n",
                3,
            ),
            ("deployments/docker/mesh.Dockerfile", "FROM changed-mesh\n", 4),
        )
        for path, content, affected_index in cases:
            with self.subTest(path=path), tempfile.TemporaryDirectory(
                prefix="codewire-runtime-image-test-"
            ) as temporary:
                repository = FixtureRepository(Path(temporary))
                repository.change(path, content)
                expected = ["unaffected"] * 5
                expected[affected_index] = "affected"
                if path.endswith(".lock"):
                    expected[1] = "affected"  # The daemon image contains the source-bound CW asset.
                document = repository.plan()
                self.assertEqual(self.runtime_states(document), tuple(expected))
                # A runtime image alone does not change the workspace; a
                # lockfile reaches it through cw's source digest.
                self.assertEqual(
                    self.workspace_states(document)[2],
                    "affected" if path.endswith(".lock") else "unaffected",
                )

    def test_runtime_artifact_fact_does_not_change_capability_ownership(self) -> None:
        path = "deployments/docker/daemon.Dockerfile"
        capabilities_before = select_capabilities([path])
        self.repo.change(path, "FROM changed-daemon\n")
        self.assertEqual(
            self.runtime_states(self.repo.plan()),
            ("unaffected", "affected", "unaffected", "unaffected", "unaffected"),
        )
        capabilities_after = select_capabilities([path])
        self.assertEqual(capabilities_after, capabilities_before)
        self.assertEqual(capabilities_after["selector_version"], "v3")
        self.assertEqual(
            capabilities_after["selection"],
            "|valid:v3|ci_plan_tests_omittable|ci_script_tests|ci_script_tests_omittable|"
            "confidential_script_tests|deploy|go_consumer_interop|go_support|policy|"
            "policy_shell_omittable|release|repo_check_self_tests_omittable|complete|",
        )

    def test_broad_runtime_crate_contexts_remain_broad(self) -> None:
        self.repo.change(
            "crates/unrelated/src/lib.rs",
            "pub fn runtime_unrelated() { panic!(); }\n",
        )
        self.assertEqual(
            self.runtime_states(self.repo.plan()),
            ("affected", "affected", "unaffected", "affected", "affected"),
        )

    def test_shared_netstack_affects_tailnet_runtime_images(self) -> None:
        self.repo.change(
            "crates/codewire-netstack/src/lib.rs",
            "pub fn netstack() { panic!(); }\n",
        )
        self.assertEqual(self.runtime_states(self.repo.plan()), ("affected",) * 5)

    def test_proto_input_affects_every_runtime_image(self) -> None:
        self.repo.change(
            "proto/codewire/v1/api.proto",
            'syntax = "proto3";\n// changed\n',
        )
        self.assertEqual(self.runtime_states(self.repo.plan()), ("affected",) * 5)

    def test_daemon_proto_input_affects_exact_consumers(self) -> None:
        self.repo.change(
            "libs/daemon-proto/proto/gateway.proto",
            'syntax = "proto3";\n// changed\n',
        )
        self.assertEqual(
            self.runtime_states(self.repo.plan()),
            ("affected", "affected", "unaffected", "affected", "unaffected"),
        )

    def test_matching_deployed_source_uses_exact_ancestor(self) -> None:
        head = self.repo.change("apps/dashboard/README.md", "unrelated deploy baseline change\n")
        candidate = self.repo.deployed_source_candidate(self.repo.base, head)
        document = self.repo.deployed_source_plan(candidate, head)
        self.assertTrue(document["baseline"]["validation"]["valid"])
        self.assertEqual(document["baseline"]["mode"], "deployed_source")
        self.assertEqual(document["baseline"]["baseline_commit"], self.repo.base)
        self.assertEqual(self.runtime_states(document), ("unaffected",) * 5)
        self.assertEqual(self.dev_release_state(document), "unaffected")

    def test_dev_release_change_is_visible_from_deployed_source(self) -> None:
        head = self.repo.change(
            "deployments/k8s/runtime-profiles/confidential-smoke/job.yaml",
            "apiVersion: batch/v1\nkind: Job\n",
        )
        candidate = self.repo.deployed_source_candidate(self.repo.base, head)
        document = self.repo.deployed_source_plan(candidate, head)
        self.assertTrue(document["baseline"]["validation"]["valid"])
        self.assertEqual(self.dev_release_state(document), "affected")
        self.assertEqual(self.runtime_states(document), ("unaffected",) * 5)

    def deploy_outputs(self, repository: FixtureRepository, document: dict, head: str) -> dict[str, str]:
        return self.adapter_outputs("apply-deploy-plan.py", repository, document, head)

    def support_outputs(self, repository: FixtureRepository, document: dict, head: str) -> dict[str, str]:
        return self.adapter_outputs("apply-support-plan.py", repository, document, head)

    def adapter_outputs(
        self, adapter: str, repository: FixtureRepository, document: dict, head: str
    ) -> dict[str, str]:
        tree = run(["git", "rev-parse", f"{head}^{{tree}}"], repository.root)
        with tempfile.TemporaryDirectory(prefix="codewire-deploy-adapter-") as temporary:
            plan_path = Path(temporary) / "plan.json"
            plan_path.write_text(json.dumps(document, sort_keys=True) + "\n")
            completed = subprocess.run(
                [
                    sys.executable,
                    str(PLANNER_PATH.parent / adapter),
                    "--plan",
                    str(plan_path),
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
        self.assertEqual(completed.stderr, "")
        return dict(line.split("=", 1) for line in completed.stdout.splitlines())

    def test_acceptance_harness_input_selects_exact_source_promotion(self) -> None:
        # promote-dev runs Dev acceptance only from the exact promoted source,
        # so a harness-only edit must promote that source to be accepted.
        for path in DEV_ACCEPTANCE_HARNESS_SPEC["inputs"]:
            with self.subTest(path=path), tempfile.TemporaryDirectory(
                prefix="codewire-acceptance-harness-test-"
            ) as temporary:
                repository = FixtureRepository(Path(temporary))
                head = repository.change(path, "# Synthetic harness edit\n")
                candidate = repository.deployed_source_candidate(repository.base, head)
                document = repository.deployed_source_plan(candidate, head)
                self.assertTrue(document["baseline"]["validation"]["valid"])
                self.assertFalse(document["degraded_reasons"])
                self.assertEqual(
                    document["artifacts"]["dev_acceptance_harness"]["state"], "affected"
                )
                self.assertEqual(self.dev_release_state(document), "unaffected")
                expected = ["unaffected"] * 5
                if path.endswith(".lock"):
                    expected[1] = "affected"
                self.assertEqual(self.runtime_states(document), tuple(expected))
                self.assertEqual(self.states(document), ("unaffected", "unaffected"))
                # Dev promotes the source without rebuilding the workspace; a
                # lockfile still reaches it through cw's source digest.
                self.assertEqual(
                    self.workspace_states(document)[2],
                    "affected" if path.endswith(".lock") else "unaffected",
                )
                self.assertEqual(
                    document["artifacts"]["workspace_image_verification"]["state"],
                    "affected" if path.endswith(".lock") else "unaffected",
                )
                outputs = self.deploy_outputs(repository, document, head)
                self.assertEqual(outputs["deploy_dev"], "true")
                self.assertEqual(outputs["reason"],
                                 "artifact_affected" if path.endswith(".lock") else "dev_acceptance_affected")
                self.assertEqual(outputs["dev_acceptance_harness_state"], "affected")

    def test_unrelated_dashboard_script_and_docs_edits_still_skip_deployment(self) -> None:
        self.repo.write("apps/dashboard/scripts/unrelated-helper.ts", "export {};\n")
        self.repo.write("apps/dashboard/README.md", "unrelated app edit\n")
        head = self.repo.change("docs/dev/notes.md", "# Unrelated notes\n")
        candidate = self.repo.deployed_source_candidate(self.repo.base, head)
        document = self.repo.deployed_source_plan(candidate, head)
        self.assertTrue(document["baseline"]["validation"]["valid"])
        self.assertEqual(document["artifacts"]["dev_acceptance_harness"]["state"], "unaffected")
        self.assertTrue(all(
            artifact["state"] == "unaffected"
            for artifact in document["artifacts"].values()
        ))
        outputs = self.deploy_outputs(self.repo, document, head)
        self.assertEqual(outputs["deploy_dev"], "false")
        self.assertEqual(outputs["reason"], "artifacts_unaffected")

    def test_acceptance_entrypoint_keeps_its_verification_capabilities(self) -> None:
        path = "scripts/runtime/dev/run-secrets-credentials-acceptance.sh"
        self.assertIn(path, DEV_ACCEPTANCE_HARNESS_SPEC["inputs"])
        self.assertNotIn(path, PRODUCTION_GRAPH["non_artifact_inputs"])
        capabilities = select_capabilities([path])
        self.assertIn("|dev_smoke_script_tests|", capabilities["selection"])

    def test_each_runtime_positive_is_visible_from_deployed_source(self) -> None:
        cases = (
            ("apps/dashboard/runtime-inventory.json", '{"changed":true}\n', 0),
            ("deployments/docker/daemon.Dockerfile", "FROM changed-daemon\n", 1),
            ("deployments/docker/derp.Cargo.lock", "version = 4\n# changed\n", 2),
            ("deployments/docker/services.Dockerfile.dockerignore", "*\n!changed\n", 3),
            ("deployments/docker/mesh.Dockerfile", "FROM changed-mesh\n", 4),
        )
        for path, content, affected_index in cases:
            with self.subTest(path=path), tempfile.TemporaryDirectory(
                prefix="codewire-deployed-source-test-"
            ) as temporary:
                repository = FixtureRepository(Path(temporary))
                head = repository.change(path, content)
                candidate = repository.deployed_source_candidate(repository.base, head)
                expected = ["unaffected"] * 5
                expected[affected_index] = "affected"
                if path.endswith(".lock"):
                    expected[1] = "affected"
                document = repository.deployed_source_plan(candidate, head)
                self.assertEqual(
                    tuple(
                        document["artifacts"][name]["state"]
                        for name in (
                            "dashboard_image",
                            "daemon_image",
                            "derp_image",
                            "services_image",
                            "mesh_image",
                        )
                    ),
                    tuple(expected),
                )

    def test_missing_failed_or_stale_deployed_source_fails_closed(self) -> None:
        missing = self.repo.root / "missing-deployed-source.json"
        missing_document = self.repo.deployed_source_plan(missing, self.repo.base)
        self.assertIn(
            "deployed source candidate is unavailable",
            missing_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.runtime_states(missing_document), ("unclassified",) * 5)

        failed = self.repo.deployed_source_candidate(
            self.repo.base, self.repo.base, retrieval_valid=False
        )
        failed_document = self.repo.deployed_source_plan(failed, self.repo.base)
        self.assertIn(
            "deployed source candidate retrieval did not succeed",
            failed_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.runtime_states(failed_document), ("unclassified",) * 5)

        head = self.repo.change("apps/dashboard/README.md", "new exact head\n")
        stale = self.repo.deployed_source_candidate(self.repo.base, self.repo.base)
        stale_document = self.repo.deployed_source_plan(stale, head)
        self.assertIn(
            "deployed source candidate is stale for the exact head",
            stale_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.runtime_states(stale_document), ("unclassified",) * 5)

    def test_ambiguous_or_wrong_deployed_source_identity_fails_closed(self) -> None:
        wrong_repository = self.repo.deployed_source_candidate(
            self.repo.base,
            self.repo.base,
            source_repository="other/repository",
        )
        wrong_document = self.repo.deployed_source_plan(wrong_repository, self.repo.base)
        self.assertIn(
            "deployed source repository is invalid",
            wrong_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.runtime_states(wrong_document), ("unclassified",) * 5)

        duplicate = self.repo.root / ".duplicate-deployed-source.json"
        duplicate.write_text(
            '{"schema":"codewire.ci-deployed-source-candidate/v1",'
            '"schema":"ambiguous"}\n'
        )
        duplicate_document = self.repo.deployed_source_plan(duplicate, self.repo.base)
        self.assertIn(
            "deployed source candidate is malformed",
            duplicate_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.runtime_states(duplicate_document), ("unclassified",) * 5)

    def test_absent_or_non_ancestor_deployed_source_fails_closed(self) -> None:
        absent = self.repo.deployed_source_candidate("f" * 40, self.repo.base)
        absent_document = self.repo.deployed_source_plan(absent, self.repo.base)
        self.assertIn(
            "deployed source is absent from canonical Git history",
            absent_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.runtime_states(absent_document), ("unclassified",) * 5)

        tree = run(["git", "rev-parse", "HEAD^{tree}"], self.repo.root)
        unrelated = run(["git", "commit-tree", tree, "-m", "unrelated deployed source"], self.repo.root)
        candidate = self.repo.deployed_source_candidate(unrelated, self.repo.base)
        document = self.repo.deployed_source_plan(candidate, self.repo.base)
        self.assertIn(
            "deployed source is not an ancestor of the exact head",
            document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.runtime_states(document), ("unclassified",) * 5)

    def test_matching_published_support_pair_uses_exact_ancestor(self) -> None:
        head = self.repo.change("apps/dashboard/README.md", "unrelated support baseline change\n")
        candidate = self.repo.support_candidate(self.repo.base)
        document = self.repo.support_plan(candidate, head)
        self.assertTrue(document["baseline"]["validation"]["valid"])
        self.assertEqual(document["baseline"]["mode"], "published_support_pair")
        self.assertEqual(document["baseline"]["baseline_commit"], self.repo.base)
        self.assertEqual(self.workspace_states(document), ("unaffected", "unaffected", "unaffected"))

    def test_commit_tagged_support_pair_is_its_own_or_an_alias_before_the_head(self) -> None:
        # A dispatch for an earlier commit reads its newest ancestor's pair by
        # that commit's tag: the pair's own revision, or an alias of an
        # earlier revision published for a commit up to the head (#6405).
        middle = self.repo.change("apps/dashboard/README.md", "unrelated support baseline change\n")
        head = self.repo.change("apps/dashboard/README.md", "another unrelated change\n")
        for tag in (self.repo.base, middle, head):
            tagged = self.repo.support_candidate(self.repo.base, tag=tag)
            document = self.repo.support_plan(tagged, head)
            self.assertTrue(document["baseline"]["validation"]["valid"], tag)
            self.assertEqual(document["baseline"]["baseline_commit"], self.repo.base)
            self.assertEqual(self.workspace_states(document), ("unaffected", "unaffected", "unaffected"))

        # An alias tag must lie between its revision and the head.
        before = self.repo.support_candidate(middle, tag=self.repo.base)
        before_document = self.repo.support_plan(before, head)
        self.assertIn(
            "published support alias tag is not between its revision and the exact head",
            before_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.workspace_states(before_document), ("unclassified", "unclassified", "unclassified"))

        beyond = self.repo.support_candidate(self.repo.base, tag=head)
        beyond_document = self.repo.support_plan(beyond, middle)
        self.assertIn(
            "published support alias tag is not between its revision and the exact head",
            beyond_document["baseline"]["validation"]["reasons"],
        )

        unknown = self.repo.support_candidate(self.repo.base, tag="f" * 40)
        self.assertIn(
            "published support alias tag is absent from canonical Git history",
            self.repo.support_plan(unknown, head)["baseline"]["validation"]["reasons"],
        )

        named = self.repo.support_candidate(self.repo.base, tag="stable")
        self.assertIn(
            "published support base tag is neither latest nor a commit",
            self.repo.support_plan(named, head)["baseline"]["validation"]["reasons"],
        )

    def test_published_support_pair_selects_relevant_changes(self) -> None:
        self.repo.write("images/base/entrypoint.sh", "#!/bin/sh\nset -eu\nexec \"$@\"\n", 0o755)
        head = self.repo.commit("base image change")
        candidate = self.repo.support_candidate(self.repo.base)
        document = self.repo.support_plan(candidate, head)
        self.assertEqual(self.workspace_states(document), ("unaffected", "affected", "affected"))

    def test_missing_or_failed_support_candidate_fails_pair_closed(self) -> None:
        missing = self.repo.root / "missing-candidate.json"
        missing_document = self.repo.support_plan(missing, self.repo.base)
        self.assertFalse(missing_document["baseline"]["validation"]["valid"])
        self.assertEqual(self.workspace_states(missing_document), ("unclassified", "unclassified", "unclassified"))

        failed = self.repo.support_candidate(self.repo.base, retrieval_valid=False)
        failed_document = self.repo.support_plan(failed, self.repo.base)
        self.assertFalse(failed_document["baseline"]["validation"]["valid"])
        self.assertEqual(self.workspace_states(failed_document), ("unclassified", "unclassified", "unclassified"))

        oversized = self.repo.root / "oversized-candidate.json"
        oversized.write_bytes(b"x" * (planner.MAX_BASELINE_CANDIDATE_BYTES + 1))
        oversized_document = self.repo.support_plan(oversized, self.repo.base)
        self.assertIn(
            "published support candidate exceeds the size limit",
            oversized_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(
            self.workspace_states(oversized_document),
            ("unclassified", "unclassified", "unclassified"),
        )

    def test_mismatched_or_malformed_support_pair_fails_closed(self) -> None:
        head = self.repo.change("apps/dashboard/README.md", "head\n")
        mismatch = self.repo.support_candidate(
            self.repo.base,
            workspace_source=head,
        )
        mismatch_document = self.repo.support_plan(mismatch, head)
        self.assertIn(
            "published support image revisions do not match",
            mismatch_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.workspace_states(mismatch_document), ("unclassified", "unclassified", "unclassified"))

        malformed = self.repo.support_candidate(self.repo.base, base_digest="not-a-digest")
        malformed_document = self.repo.support_plan(malformed, head)
        self.assertIn(
            "published support base digest is invalid",
            malformed_document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.workspace_states(malformed_document), ("unclassified", "unclassified", "unclassified"))

    def test_non_ancestor_support_source_fails_closed(self) -> None:
        tree = run(["git", "rev-parse", "HEAD^{tree}"], self.repo.root)
        unrelated = run(["git", "commit-tree", tree, "-m", "unrelated published source"], self.repo.root)
        candidate = self.repo.support_candidate(unrelated)
        document = self.repo.support_plan(candidate, self.repo.base)
        self.assertIn(
            "published support source is not an ancestor of the exact head",
            document["baseline"]["validation"]["reasons"],
        )
        self.assertEqual(self.workspace_states(document), ("unclassified", "unclassified", "unclassified"))

    def test_direct_cli_change_affects_only_cli(self) -> None:
        self.repo.change("cli/src/main.rs", "fn main() { core::run(); /* changed */ }\n")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("affected", "unaffected"))
        self.assertEqual(self.workspace_states(document), ("affected", "unaffected", "affected"))

    def test_reachable_normal_dependency_affects_both_packages(self) -> None:
        self.repo.change("core/src/lib.rs", "pub fn run() { println!(\"changed\"); }\n")
        self.assertEqual(self.states(self.repo.plan()), ("affected", "affected"))

    def test_reachable_build_dependency_affects_cli(self) -> None:
        self.repo.change("build-helper/src/lib.rs", "pub fn emit() { println!(\"cargo:rerun\"); }\n")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("affected", "unaffected"))
        self.assertEqual(self.workspace_states(document), ("affected", "unaffected", "affected"))

    def test_optional_dependency_is_conservatively_included(self) -> None:
        self.repo.change("optional-helper/src/lib.rs", "pub fn optional() { println!(\"optional\"); }\n")
        self.assertEqual(self.states(self.repo.plan()), ("affected", "unaffected"))

    def test_target_dependency_is_conservatively_included(self) -> None:
        self.repo.change("target-helper/src/lib.rs", "pub fn target() { println!(\"target\"); }\n")
        self.assertEqual(self.states(self.repo.plan()), ("affected", "unaffected"))

    def test_dev_only_and_unrelated_package_changes_do_not_affect_packages(self) -> None:
        self.repo.change("unrelated/src/lib.rs", "pub fn unrelated() { panic!(); }\n")
        self.assertEqual(self.states(self.repo.plan()), ("unaffected", "unaffected"))

    def test_billing_and_admin_proto_outside_cli_closure_do_not_package_cli(self) -> None:
        self.repo.write("billing/src/lib.rs", "pub fn bill() { /* durable billing change */ }\n")
        self.repo.write("admin-proto/src/lib.rs", "pub fn admin_contract() { /* v2 */ }\n")
        self.repo.commit("billing and isolated admin contract")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("unaffected", "unaffected"))
        self.assertEqual(self.workspace_states(document), ("unaffected", "unaffected", "affected"))
        self.assertEqual(document["artifacts"]["workspace_image_verification"]["state"], "affected")

    def test_relevant_generated_input_affects_both_packages(self) -> None:
        self.repo.change("generated/descriptor.bin", "descriptor-v2\n")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("affected", "affected"))
        self.assertEqual(self.workspace_states(document), ("affected", "unaffected", "affected"))

    def test_embedded_policy_private_protos_and_sql_affect_every_reachable_package(self) -> None:
        inputs = {
            "codewire-egress-policy": "policies/developer-v1.yaml",
            "codewire-local-credentials": "proto/codewire/local/credentials/v1/authority.proto",
            "codewire-local-vmm": "proto/codewire/local/v1/control.proto",
            "codewire-mesh": "migrations/001_initial.sql",
            "codewire-server-core": "migrations/001_initial.sql",
        }
        graph_path = "scripts/ci/plan/artifact-graph.json"
        graph = json.loads((self.repo.root / graph_path).read_text())
        for name in ("cw_cli_release_assets", "desktop_package", "workspace_cw_binary"):
            # Exercise the real package-input maps, including all three
            # consumers, against synthetic reachable dependencies.
            graph["artifacts"][name]["package_inputs"].update(
                PRODUCTION_GRAPH["artifacts"][name]["package_inputs"]
            )
        self.repo.write(graph_path, json.dumps(graph, sort_keys=True, indent=2) + "\n")
        for package, relative in inputs.items():
            directory = f"crates/{package}"
            self.repo.write(
                f"{directory}/Cargo.toml",
                f'[package]\nname = "{package}"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            self.repo.write(f"{directory}/src/lib.rs", "pub fn embedded_contract() {}\n")
            self.repo.write(f"{directory}/{relative}", "synthetic embedded input\n")
            workspace = (self.repo.root / "Cargo.toml").read_text()
            self.repo.write("Cargo.toml", workspace.replace('members = [', f'members = ["{directory}", '))
            for manifest_path in ("cli/Cargo.toml", "desktop/Cargo.toml"):
                manifest = (self.repo.root / manifest_path).read_text()
                self.repo.write(
                    manifest_path,
                    manifest.replace("[dependencies]\n", f'[dependencies]\n{package} = {{ path = "../{directory}" }}\n'),
                )
            for lock_path in ("Cargo.lock", "desktop/Cargo.lock"):
                lock = (self.repo.root / lock_path).read_text()
                self.repo.write(lock_path, lock + f'\n[[package]]\nname = "{package}"\nversion = "0.1.0"\n')
        self.repo.base = self.repo.commit("reachable embedded policy and private protocol inputs")

        for package, relative in inputs.items():
            with self.subTest(package=package):
                head = self.repo.change(f"crates/{package}/{relative}", "changed embedded input\n")
                document = self.repo.plan()
                self.assertEqual(self.states(document), ("affected", "affected"))
                self.assertEqual(document["artifacts"]["workspace_cw_binary"]["state"], "affected")
                self.assertEqual(document["artifacts"]["workspace_image_verification"]["state"], "affected")
            self.repo.base = head

    def test_desktop_detached_manifest_change_is_isolated(self) -> None:
        self.repo.change("desktop/src/main.rs", "fn main() { core::run(); println!(\"desktop\"); }\n")
        self.assertEqual(self.states(self.repo.plan()), ("unaffected", "affected"))

    def test_detached_release_profile_change_affects_desktop(self) -> None:
        manifest = (self.repo.root / "desktop/Cargo.toml").read_text().replace(
            "strip = true", "strip = true\nlto = true"
        )
        self.repo.change("desktop/Cargo.toml", manifest)
        self.assertEqual(self.states(self.repo.plan()), ("unaffected", "affected"))

    def test_cw_release_producers_and_reachable_build_script_bind_cli_assets(self) -> None:
        graph_path = "scripts/ci/plan/artifact-graph.json"
        graph = json.loads((self.repo.root / graph_path).read_text())
        graph["artifacts"]["cw_cli_release_assets"]["explicit_inputs"] = list(
            PRODUCTION_GRAPH["artifacts"]["cw_cli_release_assets"]["explicit_inputs"]
        )
        self.repo.write(graph_path, json.dumps(graph, sort_keys=True, indent=2) + "\n")
        inputs = (
            "scripts/ci/release/cw_release.py",
            "scripts/dev/cw-runtime-image.py",
            "scripts/dev/build-cw.py",
            "cli/build.rs",
        )
        for path in inputs:
            self.repo.write(path, "synthetic producer input\n")
        self.repo.base = self.repo.commit("CLI producer and build inputs")
        for path in inputs:
            with self.subTest(path=path):
                head = self.repo.change(path, "changed producer input\n")
                document = self.repo.plan()
                self.assertEqual(document["artifacts"]["cw_cli_release_assets"]["state"], "affected")
                # Declared source producers belong to the CW transport; they
                # do not change the desktop package's compiled closure.
                self.assertEqual(document["artifacts"]["desktop_package"]["state"], "unaffected")
            self.repo.base = head

    def test_cw_runtime_source_identity_and_producer_select_both_consumers(self) -> None:
        graph_path = "scripts/ci/plan/artifact-graph.json"
        graph = json.loads((self.repo.root / graph_path).read_text())
        graph["artifacts"]["cw_cli_release_assets"]["explicit_inputs"] = list(
            PRODUCTION_GRAPH["artifacts"]["cw_cli_release_assets"]["explicit_inputs"])
        self.repo.write(graph_path, json.dumps(graph, sort_keys=True, indent=2) + "\n")
        self.repo.base = self.repo.commit("Full CW release source identity")
        paths = (
            "scripts/ci/images/build-cw-runtime-source.py",
            "scripts/ci/images/prepare-cw-source-context.py",
            "scripts/ci/images/finalize-cw-runtime-source.py",
            "images/cw-runtime/Dockerfile",
            "scripts/ci/verify/build-linux-vmm-kernel.py",
            "images/base/apt-get-with-retry",
            "scripts/dev/build-native-managed-agent.py",
            "crates/unrelated/src/lib.rs",
        )
        for path in paths:
            with self.subTest(path=path):
                head = self.repo.change(path, "Changed source identity input\n")
                document = self.repo.plan()
                for artifact in ("cw_cli_release_assets", "cw_runtime_image_asset", "daemon_image",
                                 "workspace_image_verification", "workspace_image"):
                    self.assertEqual(document["artifacts"][artifact]["state"], "affected")
                # The new transport binds the full declared source digest;
                # the Rust dependency closure still describes compiled code.
                self.assertEqual(document["artifacts"]["workspace_cw_binary"]["state"], "unaffected")
            self.repo.base = head

    def test_cw_runtime_asset_graph_tracks_the_shared_source_contract(self) -> None:
        import ast

        release_path = PLANNER_PATH.parents[3] / "scripts/ci/release/cw_release.py"
        declaration = next(node for node in ast.parse(release_path.read_text()).body
                           if isinstance(node, ast.Assign)
                           and any(isinstance(target, ast.Name) and target.id == "SOURCE_PATHSPEC"
                                   for target in node.targets))
        patterns = ast.literal_eval(declaration.value)
        expected = [pattern + "/**" if (PLANNER_PATH.parents[3] / pattern).is_dir() else pattern
                    for pattern in patterns]
        prepare_path = PLANNER_PATH.parents[3] / "scripts/ci/images/prepare-cw-source-context.py"
        declaration = next(node for node in ast.parse(prepare_path.read_text()).body
                           if isinstance(node, ast.Assign)
                           and any(isinstance(target, ast.Name) and target.id == "PREREQUISITES"
                                   for target in node.targets))
        expected.extend(path for path in ast.literal_eval(declaration.value) if path not in expected)
        self.assertEqual(CW_RUNTIME_ASSET_SPEC["inputs"], expected)
        self.assertTrue(set(expected) <= set(PRODUCTION_GRAPH["artifacts"]["cw_cli_release_assets"]["explicit_inputs"]))
        excluded_decl = next(
            node for node in ast.parse(release_path.read_text()).body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "NON_CLI_EXCLUDED_CRATES"
                    for target in node.targets)
        )
        expected_excluded = list(ast.literal_eval(excluded_decl.value))
        self.assertEqual(CW_RUNTIME_ASSET_SPEC.get("exclude_non_cli_crates"), expected_excluded)
        self.assertEqual(
            PRODUCTION_GRAPH["artifacts"]["cw_cli_release_assets"].get("exclude_non_cli_crates"),
            expected_excluded,
        )
        self.assertEqual(
            DAEMON_IMAGE_SPEC.get("exclude_non_cli_crates"),
            expected_excluded,
        )
        release_ast = ast.parse(release_path.read_text()).body
        target_dirs_decl = next(
            node for node in release_ast
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "NON_CLI_TARGET_ROOT_DIRS"
                    for target in node.targets)
        )
        self.assertEqual(planner.NON_CLI_TARGET_ROOT_DIRS, ast.literal_eval(target_dirs_decl.value))
        self.assertEqual(PRODUCTION_GRAPH["artifacts"]["workspace_cw_binary"]["profiles"], ["release", "ci"])
        self.assertIn("x86_64-unknown-linux-musl",
                      PRODUCTION_GRAPH["artifacts"]["workspace_cw_binary"]["release_targets"])

    def test_is_excluded_non_cli_source_keeps_cargo_target_roots_only(self) -> None:
        excluded = ("crates/codewire-orchestration", "crates/codewire-egress-node", "crates/codewire-desktop")
        kept = (
            "crates/codewire-orchestration/Cargo.toml",
            "crates/codewire-orchestration/build.rs",
            "crates/codewire-orchestration/src/lib.rs",
            "crates/codewire-orchestration/src/main.rs",
            "crates/codewire-orchestration/src/bin/crd-smoke.rs",
            "crates/codewire-orchestration/src/bin/crd-smoke/main.rs",
            "crates/codewire-orchestration/examples/dind-storage-fixture.rs",
            "crates/codewire-orchestration/examples/dind-storage-fixture/main.rs",
            "crates/codewire-egress-node/tests/launch.rs",
            "crates/codewire-egress-node/tests/launch/main.rs",
            "crates/codewire-egress-node/benches/perf.rs",
            "crates/codewire-egress-node/benches/perf/main.rs",
        )
        skipped = (
            "crates/codewire-orchestration/src/worker/create.rs",
            "crates/codewire-orchestration/src/bin/temporal-fencing-smoke/workers.rs",
            "crates/codewire-orchestration/examples/dind-storage-fixture/helper.rs",
            "crates/codewire-orchestration/examples/a/b/main.rs",
            "crates/codewire-orchestration/examples//main.rs",
            "crates/codewire-orchestration/tests/wire_contract/connect_smoke.rs",
            "crates/codewire-orchestration/tests/wire_contract/mod.rs",
            "crates/codewire-desktop/Cargo.toml",
            "crates/codewire-desktop/src/main.rs",
        )
        for path in kept:
            self.assertFalse(planner.is_excluded_non_cli_source(path, excluded), path)
        for path in skipped:
            self.assertTrue(planner.is_excluded_non_cli_source(path, excluded), path)

    def test_non_cli_crate_internal_module_does_not_invalidate_workspace_support_pair(self) -> None:
        graph_path = "scripts/ci/plan/artifact-graph.json"
        graph = json.loads((self.repo.root / graph_path).read_text())
        graph["artifacts"]["cw_cli_release_assets"]["explicit_inputs"] = list(
            PRODUCTION_GRAPH["artifacts"]["cw_cli_release_assets"]["explicit_inputs"]
        )
        graph["artifacts"]["cw_cli_release_assets"]["exclude_non_cli_crates"] = list(
            PRODUCTION_GRAPH["artifacts"]["cw_cli_release_assets"]["exclude_non_cli_crates"]
        )
        self.repo.write(graph_path, json.dumps(graph, sort_keys=True, indent=2) + "\n")
        self.repo.write("crates/codewire-dashboard-web/Cargo.toml", '[package]\nname = "codewire-dashboard-web"\nversion = "0.1.0"\n')
        self.repo.write("crates/codewire-dashboard-web/src/lib.rs", "pub mod routes;\n")
        self.repo.write("crates/codewire-dashboard-web/src/routes/credentials.rs", "pub fn v1() {}\n")
        self.repo.write("crates/codewire-dashboard-web/tests/support/helper.rs", "pub fn h1() {}\n")
        self.repo.write("crates/codewire-dashboard-web/examples/fixture.rs", "fn main() {}\n")
        self.repo.base = self.repo.commit("add non-cli dashboard crate")

        self.repo.change("crates/codewire-dashboard-web/src/routes/credentials.rs", "pub fn v2() {}\n")
        self.repo.change("crates/codewire-dashboard-web/tests/support/helper.rs", "pub fn h2() {}\n")
        document = self.repo.plan()
        for artifact in (
            "cw_cli_release_assets",
            "cw_runtime_image_asset",
            "workspace_image_verification",
            "workspace_image",
        ):
            self.assertEqual(document["artifacts"][artifact]["state"], "unaffected", artifact)

        self.repo.base = run(["git", "rev-parse", "HEAD"], self.repo.root)
        self.repo.change("crates/codewire-dashboard-web/examples/fixture.rs", "fn main() { let _ = 1; }\n")
        document = self.repo.plan()
        self.assertEqual(document["artifacts"]["cw_runtime_image_asset"]["state"], "affected")
        self.assertEqual(document["artifacts"]["workspace_image"]["state"], "affected")

        self.repo.base = run(["git", "rev-parse", "HEAD"], self.repo.root)
        self.repo.change("crates/codewire-dashboard-web/Cargo.toml", '[package]\nname = "codewire-dashboard-web"\nversion = "0.1.1"\n')
        document = self.repo.plan()
        self.assertEqual(document["artifacts"]["cw_runtime_image_asset"]["state"], "affected")
        self.assertEqual(document["artifacts"]["workspace_image"]["state"], "affected")

    def test_compile_time_package_metadata_change_affects_cli(self) -> None:
        manifest = (self.repo.root / "cli/Cargo.toml").read_text().replace(
            'edition = "2021"', 'edition = "2021"\nauthors = ["Changed Author"]'
        )
        self.repo.change("cli/Cargo.toml", manifest)
        self.assertEqual(self.states(self.repo.plan()), ("affected", "unaffected"))

    def test_test_only_change_does_not_change_package_artifact(self) -> None:
        self.repo.change("cli/tests/cli.rs", "#[test] fn smoke() { assert!(true); }\n")
        self.assertEqual(self.states(self.repo.plan()), ("unaffected", "unaffected"))

    def test_rust_test_module_change_leaves_every_artifact_unaffected(self) -> None:
        """A #[cfg(test)] module compiles into test builds alone (#3194).

        Main c2b844b9a changed only a preview database_tests.rs and rebuilt both
        support image platforms; a production module change still selects.
        """
        self.repo.write("core/src/lib.rs", "pub fn run() { helper::help(); }\nmod helper;\n"
                        "#[cfg(test)]\nmod database_tests;\n")
        self.repo.write("core/src/helper.rs", "pub fn help() {}\n")
        self.repo.write("core/src/database_tests.rs", "#[test] fn reads() {}\n")
        self.repo.write("crates/codewire-tailnet/src/lib.rs",
                        "pub fn tailnet() {}\n#[cfg(all(test, target_os = \"linux\"))]\n"
                        "#[path = \"tailnet/linux_tests.rs\"]\nmod linux_tests;\n")
        self.repo.write("crates/codewire-tailnet/src/tailnet/linux_tests.rs", "#[test] fn linux() {}\n")
        self.repo.base = self.repo.commit("test modules")

        self.repo.change("core/src/database_tests.rs", "#[test] fn reads_more() {}\n")
        self.assertEqual(self.changed_artifacts(self.repo.plan()), {})
        self.repo.base = run(["git", "rev-parse", "HEAD"], self.repo.root)
        self.repo.change("crates/codewire-tailnet/src/tailnet/linux_tests.rs", "#[test] fn linux_more() {}\n")
        self.assertEqual(self.changed_artifacts(self.repo.plan()), {})

        # The production module beside them still selects its artifacts.
        self.repo.base = run(["git", "rev-parse", "HEAD"], self.repo.root)
        self.repo.change("core/src/helper.rs", "pub fn help() { let _ = 1; }\n")
        self.assertEqual(self.states(self.repo.plan()), ("affected", "affected"))

    def test_a_test_module_of_a_shipped_test_binary_stays_an_image_input(self) -> None:
        # The Kind services image ships codewire-credential-service's lib test
        # binary, so its test modules are services image inputs.
        self.repo.write("crates/codewire-credential-service/src/lib.rs",
                        "pub fn serve() {}\n#[cfg(test)]\nmod tests;\n")
        self.repo.write("crates/codewire-credential-service/src/tests.rs", "#[test] fn fixture() {}\n")
        self.repo.base = self.repo.commit("credential service fixture")
        self.repo.change("crates/codewire-credential-service/src/tests.rs", "#[test] fn fixture_more() {}\n")
        changed = self.changed_artifacts(self.repo.plan())
        self.assertEqual(changed.get("services_image"), "affected")

    def test_unknown_reachable_path_fails_closed_for_owning_artifact(self) -> None:
        self.repo.change("cli/assets/theme.dat", "new asset\n")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("unclassified", "unaffected"))
        self.assertEqual(
            self.workspace_states(document),
            ("unclassified", "unaffected", "unclassified"),
        )

    def test_runtime_crates_ownership_does_not_hide_unknown_reachable_input(self) -> None:
        # Production runtime images own crates/**. An overlapping image input
        # must not classify an unmodeled embedded CLI asset as unchanged.
        (self.repo.root / "crates").mkdir(exist_ok=True)
        (self.repo.root / "cli").rename(self.repo.root / "crates/cli")
        manifest = (self.repo.root / "crates/cli/Cargo.toml").read_text()
        self.repo.write("crates/cli/Cargo.toml", manifest.replace('path = "../', 'path = "../../'))
        workspace = (self.repo.root / "Cargo.toml").read_text()
        self.repo.write("Cargo.toml", workspace.replace('"cli",', '"crates/cli",'))
        self.repo.base = self.repo.commit("reachable CLI under runtime image ownership")

        self.repo.change("crates/cli/assets/theme.dat", "new embedded asset\n")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("unclassified", "unaffected"))
        self.assertEqual(
            document["artifacts"]["workspace_cw_binary"]["state"], "unclassified"
        )
        self.assertIn(
            "crates/cli/assets/theme.dat",
            document["artifacts"]["workspace_cw_binary"]["explanations"][0],
        )
        self.assertEqual(document["artifacts"]["services_image"]["state"], "affected")

        self.repo.base = run(["git", "rev-parse", "HEAD"], self.repo.root)
        (self.repo.root / "crates/cli/assets/theme.dat").unlink()
        self.repo.commit("remove unknown reachable input")
        self.assertEqual(self.states(self.repo.plan()), ("unclassified", "unaffected"))

        self.repo.base = run(["git", "rev-parse", "HEAD"], self.repo.root)
        self.repo.change("crates/cli/src/main.rs", "fn main() { println!(\"known source\"); }\n")
        self.assertEqual(self.states(self.repo.plan()), ("affected", "unaffected"))

    def test_unrelated_runtime_asset_does_not_select_rust_artifacts(self) -> None:
        self.repo.change("crates/unrelated/assets/theme.dat", "runtime-only asset\n")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("unaffected", "unaffected"))
        self.assertEqual(document["artifacts"]["workspace_cw_binary"]["state"], "unaffected")
        self.assertEqual(document["artifacts"]["workspace_image_verification"]["state"], "unaffected")
        self.assertEqual(document["artifacts"]["services_image"]["state"], "affected")

    def test_known_non_artifact_changes_leave_artifacts_unaffected(self) -> None:
        self.repo.change("AGENTS.md", "# Agent policy\n")
        self.repo.change("CLAUDE.md", "AGENTS.md\n")
        # The specification is prose no artifact is built from. Unlisted, it made
        # every artifact unclassified: on 2026-11-15 a two-file docs change waited
        # from 19:55Z for a Rust build it did not need (#4931).
        self.repo.change("SPEC.md", "# Specification\n")
        self.repo.change(".agents/skills/example/SKILL.md", "# Example skill\n")
        self.repo.change("docs/dev/AGENT-WORKFLOW.md", "# Agent workflow\n")
        document = self.repo.plan()
        self.assertFalse(document["degraded_reasons"])
        self.assertEqual(self.states(document), ("unaffected", "unaffected"))
        self.assertEqual(
            self.workspace_states(document),
            ("unaffected", "unaffected", "unaffected"),
        )
        self.assertEqual(
            self.runtime_states(document),
            (
                "unaffected",
                "unaffected",
                "unaffected",
                "unaffected",
                "unaffected",
            ),
        )

    def test_runtime_signing_changes_do_not_select_product_builds(self) -> None:
        self.repo.write(
            "scripts/ci/images/cosign-private-signing-config.json",
            '{"privateInfrastructure": true}\n',
        )
        self.repo.write(
            "scripts/ci/images/sign-runtime-image-set.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            0o755,
        )
        self.repo.write(
            "scripts/ci/tests/test-sign-runtime-image-set.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            0o755,
        )
        self.repo.write(
            "scripts/ci/trust/codewire-runtime-signing.pub",
            "fixture public key\n",
        )
        self.repo.commit("runtime signing change")

        document = self.repo.plan()
        self.assertFalse(document["degraded_reasons"])
        self.assertTrue(
            all(
                artifact["state"] == "unaffected"
                for artifact in document["artifacts"].values()
            )
        )

    def test_kind_suite_fixture_is_policy_only_without_artifact_changes(self) -> None:
        path = "scripts/ci/tests/test-kind-e2e-suites.sh"
        self.assertIn(path, PRODUCTION_GRAPH["non_artifact_inputs"])
        self.repo.write(path, "#!/usr/bin/env bash\nset -euo pipefail\n", 0o755)
        self.repo.commit("kind suite fixture change")
        document = self.repo.plan()
        self.assertFalse(document["degraded_reasons"])
        self.assertTrue(all(
            artifact["state"] == "unaffected"
            for artifact in document["artifacts"].values()
        ))
        capabilities = select_capabilities([path])
        self.assertIn("|policy|", capabilities["selection"])

    def test_unlisted_ci_test_script_is_no_rust_input(self) -> None:
        # Before #2897 any unlisted script made the cw, desktop and workspace
        # binaries unclassified. No crate compiles from scripts/, so a script
        # is an input only of the artifacts that list it.
        self.repo.write(
            "scripts/ci/tests/test-kind-e2e-suites.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            0o755,
        )
        self.repo.change("scripts/ci/tests/test-kind-e2e-unreviewed.sh", "# Unlisted test\n")
        document = self.repo.plan()
        self.assertFalse(document["degraded_reasons"])
        self.assertTrue(all(
            artifact["state"] == "unaffected"
            for artifact in document["artifacts"].values()
        ))

    def test_unknown_input_inside_a_rust_closure_still_fails_closed(self) -> None:
        # The scripts root is unrelated to Rust; a file a crate could embed is
        # not, wherever its name or neighbors suggest otherwise.
        self.repo.write("scripts/dev/fixture-tool.py", "print('changed')\n", 0o755)
        self.repo.change("core/assets/embedded.dat", "unknown reachable input\n")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("unclassified", "unclassified"))
        self.assertIn(
            "core/assets/embedded.dat",
            document["artifacts"]["cw_cli_release_assets"]["explanations"][0],
        )

    def test_credential_acceptance_paths_keep_capability_checks_without_artifact_changes(self) -> None:
        for path in CREDENTIAL_ACCEPTANCE_PATHS:
            self.assertIn(path, PRODUCTION_GRAPH["non_artifact_inputs"])
            self.repo.write(path, "# Synthetic acceptance-only edit\n")
        self.repo.commit("credential acceptance helpers")
        document = self.repo.plan()
        self.assertTrue(all(
            artifact["state"] == "unaffected"
            for artifact in document["artifacts"].values()
        ))
        capabilities = select_capabilities(list(CREDENTIAL_ACCEPTANCE_PATHS))
        self.assertIn("|dev_smoke_script_tests|", capabilities["selection"])
        self.assertIn("|policy|", capabilities["selection"])

    def test_exact_main_credential_acceptance_and_policy_edits_skip_publication(self) -> None:
        for path in CREDENTIAL_ACCEPTANCE_PATHS:
            self.repo.write(path, "# Synthetic acceptance-only edit\n")
        for path in (
            "scripts/ci/select/select-verification.sh",
            "scripts/ci/tests/test-select-verification.sh",
            "scripts/ci/verify/run-product-verification.sh",
        ):
            self.repo.write(path, "# Synthetic verifier-policy edit\n")
        head = self.repo.commit("acceptance helpers plus verifier policy")
        # Proposed policy must not exempt its own PR qualification.
        self.assertTrue(all(
            artifact["state"] == "unclassified"
            for artifact in self.repo.plan()["artifacts"].values()
        ))
        deployed = self.repo.deployed_source_candidate(self.repo.base, head)
        support = self.repo.support_candidate(self.repo.base)
        for document in (
            self.repo.deployed_source_plan(deployed, head),
            self.repo.support_plan(support, head),
        ):
            self.assertTrue(document["baseline"]["validation"]["valid"])
            self.assertFalse(document["degraded_reasons"])
            self.assertTrue(all(
                artifact["state"] == "unaffected"
                for artifact in document["artifacts"].values()
            ))

    def test_exact_main_policy_edit_does_not_hide_an_unknown_rust_input(self) -> None:
        # Exact-head planning ignores the policy edit, never a file a crate
        # could embed. The unlisted runtime script beside it is no Rust input.
        self.repo.write("scripts/ci/select/credential-fixture.sh", "# Policy edit\n")
        self.repo.write(
            "scripts/runtime/dev/provider-openai-unreviewed.sh", "# Unlisted script\n"
        )
        head = self.repo.change("core/assets/embedded.dat", "unknown reachable input\n")
        candidate = self.repo.deployed_source_candidate(self.repo.base, head)
        support = self.repo.support_candidate(self.repo.base)
        for document in (
            self.repo.deployed_source_plan(candidate, head),
            self.repo.support_plan(support, head),
        ):
            self.assertTrue(document["baseline"]["validation"]["valid"])
            self.assertEqual(self.states(document), ("unclassified",) * 2)
            self.assertEqual(
                self.workspace_states(document),
                ("unclassified", "unaffected", "unclassified"),
            )
            self.assertIn(
                "core/assets/embedded.dat",
                document["artifacts"]["workspace_cw_binary"]["explanations"][0],
            )
            self.assertEqual(
                document["artifacts"]["daemon_image"]["state"], "unclassified"
            )

    def test_credential_acceptance_does_not_hide_real_runtime_image_changes(self) -> None:
        self.repo.write(CREDENTIAL_ACCEPTANCE_PATHS[0], "# Acceptance-only edit\n")
        head = self.repo.change("apps/dashboard/runtime-inventory.json", '{"new":true}\n')
        candidate = self.repo.deployed_source_candidate(self.repo.base, head)
        document = self.repo.deployed_source_plan(candidate, head)
        self.assertEqual(
            self.runtime_states(document),
            ("affected", "unaffected", "unaffected", "unaffected", "unaffected"),
        )
        # The dashboard image is not in the workspace image (owner, 2026-11-12, #3013).
        self.assertEqual(document["artifacts"]["workspace_image"]["state"], "unaffected")

    def test_unknown_root_path_still_fails_closed(self) -> None:
        self.repo.change("unknown-root-input.txt", "unknown\n")
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("unclassified", "unclassified"))
        self.assertEqual(
            self.workspace_states(document),
            ("unclassified", "unaffected", "unclassified"),
        )

    def changed_artifacts(self, document: dict) -> dict[str, str]:
        return {
            name: artifact["state"]
            for name, artifact in document["artifacts"].items()
            if artifact["state"] != "unaffected"
        }

    def every_plan(self, repository: FixtureRepository, head: str) -> dict[str, dict]:
        """The previous-policy plan (pull request or main push) and both exact-head plans."""
        return {
            "previous-policy": repository.plan(head),
            "support": repository.support_plan(
                repository.support_candidate(repository.base), head
            ),
            "deploy": repository.deployed_source_plan(
                repository.deployed_source_candidate(repository.base, head), head
            ),
        }

    def test_developer_script_hook_and_ci_test_select_no_build(self) -> None:
        # Before #2897 each of these made cw_cli_release_assets,
        # desktop_package and workspace_cw_binary unclassified and, through
        # the cw runtime asset, the daemon, workspace and workspace
        # verification images too (Deploy Dev 15027 and 15320).
        for path, content in (
            ("scripts/dev/fixture-tool.py", "print('changed')\n"),
            (".githooks/pre-push", "#!/bin/sh\necho changed\n"),
            ("scripts/ci/tests/test-fixture-tool.sh", "#!/bin/sh\necho changed\n"),
        ):
            with self.subTest(path=path), tempfile.TemporaryDirectory(
                prefix="codewire-script-only-"
            ) as temporary:
                repository = FixtureRepository(Path(temporary))
                head = repository.change(path, content)
                plans = self.every_plan(repository, head)
                for mode, document in plans.items():
                    self.assertFalse(document["degraded_reasons"], mode)
                    self.assertEqual(self.changed_artifacts(document), {}, mode)
                support = self.support_outputs(repository, plans["support"], head)
                self.assertEqual(support["build_support_images"], "false")
                self.assertEqual(support["reason"], "artifacts_unaffected")
                deploy = self.deploy_outputs(repository, plans["deploy"], head)
                self.assertEqual(deploy["deploy_dev"], "false")

    def test_only_a_change_to_the_pair_bytes_builds_the_support_pair(self) -> None:
        # The workspace image updates only when it needs to (owner, 2026-11-12,
        # #3013): a docs or dashboard change once rebuilt the whole pair,
        # because the workspace depended on every Dev-selected image.
        cases = (
            ("apps/docs/zola/content/changed.md", "+++\ntitle = 'changed'\n+++\n", "false"),
            ("apps/dashboard/runtime-inventory.json", '{"changed": true}\n', "false"),
            ("images/workspace/Dockerfile", "FROM changed-workspace\n", "true"),
            ("cli/src/main.rs", "fn main() { renamed_core::run(); let _changed = 1; }\n", "true"),
        )
        for path, content, build in cases:
            with self.subTest(path=path), tempfile.TemporaryDirectory(
                prefix="codewire-support-pair-bytes-"
            ) as temporary:
                repository = FixtureRepository(Path(temporary))
                head = repository.change(path, content)
                document = repository.support_plan(repository.support_candidate(repository.base), head)
                self.assertFalse(document["degraded_reasons"])
                support = self.support_outputs(repository, document, head)
                self.assertEqual(support["build_support_images"], build)

    def test_image_build_scripts_still_select_their_images(self) -> None:
        # A script an artifact lists stays that artifact's input; the scripts
        # root only stopped unlisted scripts from looking like Rust inputs.
        runtime_cw = {
            "cw_runtime_image_asset",
            "daemon_image",
            "workspace_image",
            "workspace_image_verification",
        }
        cases = {
            "scripts/ci/images/build-push-image.sh": {"daemon_image", "workspace_image"},
            "scripts/ci/images/compute-image-tags.sh": {"daemon_image", "workspace_image"},
            "scripts/ci/images/image-bundle.py": {"daemon_image", "workspace_image"},
            "scripts/ci/setup/fetch-openbao-harbor-credentials.sh": {
                "daemon_image",
                "workspace_image",
                "workspace_image_verification",
            },
            "scripts/ci/setup/fetch-openbao-arm64-buildkit-client.sh": {"workspace_image"},
            "scripts/ci/images/build-support-platform.sh": {"workspace_image"},
            # The contract verifies the image it runs on and builds nothing:
            # a change to it is proven on a pull request's own workspace
            # image (owner, 2026-11-12, #3013).
            "scripts/ci/images/run-workspace-contract-on-image.sh": {"workspace_image_verification"},
            "scripts/ci/verify/workspace-agent-contract.sh": {"workspace_image_verification"},
            "scripts/ci/images/run-rust-build.sh": runtime_cw,
            "scripts/dev/build-cw.py": runtime_cw,
            "scripts/ci/verify/verify-workspace-image.sh": {"workspace_image_verification"},
            "scripts/runtime/dev/smoke-dev.sh": {"dev_acceptance_harness"},
            "scripts/ci/release/package-cli.sh": {"cw_cli_release_assets"},
        }
        for path, expected in cases.items():
            with self.subTest(path=path), tempfile.TemporaryDirectory(
                prefix="codewire-image-script-"
            ) as temporary:
                repository = FixtureRepository(Path(temporary))
                head = repository.change(path, "# Synthetic build input edit\n")
                for mode, document in self.every_plan(repository, head).items():
                    changed = self.changed_artifacts(document)
                    self.assertEqual(set(changed), expected, mode)
                    self.assertEqual(set(changed.values()), {"affected"}, mode)

    def test_workspace_pin_change_selects_what_compiles_the_pin(self) -> None:
        # The pin bot's only change is crates/codewire-workspace-image/src/pin.rs,
        # which cw compiles. The packaged and workspace cw and every image that
        # carries cw or builds crates/** are affected, never unclassified; the
        # desktop, base and DERP images are not.
        repository = self.repo
        repository.add_workspace_pin_crate()
        head = repository.change(
            WORKSPACE_PIN, 'pub const WORKSPACE_IMAGE: &str = "workspace@sha256:two";\n'
        )
        plans = self.every_plan(repository, head)
        for document in plans.values():
            self.assertFalse(document["degraded_reasons"])
            self.assertNotIn("unclassified", self.changed_artifacts(document).values())
            self.assertEqual(self.states(document), ("affected", "unaffected"))
            self.assertEqual(
                self.workspace_states(document), ("affected", "unaffected", "affected")
            )
            self.assertEqual(
                self.runtime_states(document),
                ("affected", "affected", "unaffected", "affected", "affected"),
            )
            self.assertEqual(
                document["artifacts"]["workspace_image_verification"]["state"], "affected"
            )
        support = self.support_outputs(repository, plans["support"], head)
        self.assertEqual(support["build_support_images"], "true")
        self.assertEqual(support["reason"], "artifact_affected")
        deploy = self.deploy_outputs(repository, plans["deploy"], head)
        self.assertEqual(deploy["deploy_dev"], "true")
        self.assertEqual(deploy["reason"], "artifact_affected")

    def test_base_change_affects_the_atomic_workspace_pair(self) -> None:
        self.repo.write("images/base/entrypoint.sh", "#!/bin/sh\nset -eu\nexec \"$@\"\n", 0o755)
        self.repo.commit("base entrypoint change")
        self.assertEqual(
            self.workspace_states(self.repo.plan()),
            ("unaffected", "affected", "affected"),
        )

    def test_workspace_dockerfile_change_affects_only_workspace_image(self) -> None:
        self.repo.change(
            "images/workspace/Dockerfile",
            "FROM ${BASE_IMAGE_REF}\nRUN printf workspace-v2\\n\n",
        )
        self.assertEqual(
            self.workspace_states(self.repo.plan()),
            ("unaffected", "unaffected", "affected"),
        )

    def test_confidential_probe_change_affects_only_probe_image(self) -> None:
        self.repo.change(
            "images/confidential-probe/Dockerfile",
            "FROM scratch\n",
        )
        artifacts = self.repo.plan()["artifacts"]
        self.assertEqual(artifacts["confidential_probe_image"]["state"], "affected")
        self.assertEqual(self.workspace_states(self.repo.plan()), ("unaffected",) * 3)

    def test_unrelated_lock_record_selects_workspace_for_runtime_release(self) -> None:
        lockfile = (self.repo.root / "Cargo.lock").read_text()
        self.repo.change(
            "Cargo.lock",
            lockfile
            + "\n[[package]]\nname = \"unreachable-external\"\nversion = \"9.9.9\"\n"
            + "source = \"registry+https://example.invalid/index\"\n"
            + "checksum = \"unreachable\"\n",
        )
        self.assertEqual(
            self.workspace_states(self.repo.plan()),
            ("unaffected", "unaffected", "affected"),
        )

    def test_policy_change_fails_every_artifact_closed(self) -> None:
        self.repo.change("scripts/ci/plan/new-policy-input.txt", "policy change\n")
        with mock.patch.object(
            planner, "cargo_metadata", side_effect=fixture_cargo_metadata
        ) as metadata:
            document = planner.plan(
                self.repo.root, self.repo.base, "HEAD", self.repo.base
            )
        self.assertTrue(all(value["state"] == "unclassified" for value in document["artifacts"].values()))
        self.assertEqual(metadata.call_count, 2)
        for artifact in ("rust_cache_cli", "rust_cache_workspace"):
            cache = document["artifacts"][artifact]
            self.assertRegex(cache["baseline_cache_fingerprint"], r"^[0-9a-f]{64}$")
            self.assertEqual(
                cache["baseline_cache_fingerprint"], cache["head_cache_fingerprint"]
            )

    def test_exact_main_policy_change_uses_artifact_fingerprints(self) -> None:
        head = self.repo.change(
            "scripts/ci/plan/new-policy-input.txt",
            "protected main policy change\n",
        )

        deployed_candidate = self.repo.deployed_source_candidate(self.repo.base, head)
        deployed_document = self.repo.deployed_source_plan(deployed_candidate, head)
        self.assertTrue(deployed_document["baseline"]["validation"]["valid"])
        self.assertTrue(
            all(
                artifact["state"] == "unaffected"
                for artifact in deployed_document["artifacts"].values()
            )
        )

        support_candidate = self.repo.support_candidate(self.repo.base)
        support_document = self.repo.support_plan(support_candidate, head)
        self.assertTrue(support_document["baseline"]["validation"]["valid"])
        self.assertTrue(
            all(
                artifact["state"] == "unaffected"
                for artifact in support_document["artifacts"].values()
            )
        )

        # A policy edit beside a real change: before #2897 every artifact was
        # unclassified, so a published or deployed range that crossed any
        # policy commit rebuilt everything. The head policy is authoritative
        # here; only the dashboard image changes.
        # (The candidates above are untracked files an unknown root path
        # would otherwise commit.)
        deployed_candidate.unlink()
        support_candidate.unlink()
        mixed_head = self.repo.change(
            "apps/dashboard/runtime-inventory.json",
            '{"changed": true}\n',
        )
        for document in (
            self.repo.deployed_source_plan(
                self.repo.deployed_source_candidate(self.repo.base, mixed_head),
                mixed_head,
            ),
            self.repo.support_plan(self.repo.support_candidate(self.repo.base), mixed_head),
        ):
            self.assertTrue(document["baseline"]["validation"]["valid"])
            self.assertFalse(document["degraded_reasons"])
            changed = {
                name
                for name, artifact in document["artifacts"].items()
                if artifact["state"] != "unaffected"
            }
            self.assertEqual(changed, {"dashboard_image"})
            self.assertEqual(
                document["artifacts"]["dashboard_image"]["state"], "affected"
            )

        # The same range planned with the previous policy (a pull request or
        # a main push) still fails every artifact closed.
        self.assertTrue(all(
            artifact["state"] == "unclassified"
            for artifact in self.repo.plan(mixed_head)["artifacts"].values()
        ))

    def test_exact_main_policy_only_range_publishes_nothing_and_adapters_skip(self) -> None:
        head = self.repo.change(
            "scripts/ci/plan/artifact-graph-notes.txt",
            "a reviewed policy edit\n",
        )
        support = self.support_outputs(
            self.repo,
            self.repo.support_plan(self.repo.support_candidate(self.repo.base), head),
            head,
        )
        self.assertEqual(support["build_support_images"], "false")
        self.assertEqual(support["build_confidential_probe_image"], "false")
        self.assertEqual(support["reason"], "artifacts_unaffected")
        deployed = self.repo.deployed_source_plan(
            self.repo.deployed_source_candidate(self.repo.base, head), head
        )
        outputs = self.deploy_outputs(self.repo, deployed, head)
        self.assertEqual(outputs["deploy_dev"], "false")
        self.assertEqual(outputs["reason"], "artifacts_unaffected")

    def test_non_artifact_workflow_change_does_not_select_builds(self) -> None:
        self.repo.change(
            ".gitea/workflows/mirror-github.yaml",
            "name: Mirror GitHub\n",
        )
        document = self.repo.plan()
        self.assertTrue(
            all(
                value["state"] == "unaffected"
                for value in document["artifacts"].values()
            )
        )

    def test_exact_main_dispatch_controls_do_not_select_builds(self) -> None:
        self.repo.write(".gitea/workflows/ci.yaml", "name: CI\n")
        self.repo.write(
            "scripts/ci/select/emit-verification-matrices.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            0o755,
        )
        self.repo.write(
            "scripts/ci/select/require-verification-results.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            0o755,
        )
        self.repo.write(
            "scripts/ci/select/select-verification.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            0o755,
        )
        self.repo.write(
            "scripts/ci/receipts/verify-tested-tree-receipt.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            0o755,
        )
        for name in (
            "test-emit-verification-matrices.sh",
            "test-require-verification-results.sh",
            "test-select-verification.sh",
            "test-shellcheck-policy-domain.sh",
            "test-verify-tested-tree-receipt.sh",
        ):
            self.repo.write(
                f"scripts/ci/tests/{name}",
                "#!/usr/bin/env bash\nset -euo pipefail\n",
                0o755,
            )
        self.repo.write(
            "scripts/ci/verify/run-product-verification.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            0o755,
        )
        head = self.repo.commit("reviewed dispatch-only controls")
        candidate = self.repo.deployed_source_candidate(self.repo.base, head)
        document = self.repo.deployed_source_plan(candidate, head)
        self.assertFalse(document["degraded_reasons"])
        self.assertTrue(
            all(
                value["state"] == "unaffected"
                for value in document["artifacts"].values()
            )
        )

    def test_legacy_selector_change_fails_every_artifact_closed(self) -> None:
        self.repo.change("scripts/ci/select/select-verification.sh", "#!/bin/sh\nexit 0\n")
        document = self.repo.plan()
        self.assertTrue(all(value["state"] == "unclassified" for value in document["artifacts"].values()))
        for artifact in ("rust_cache_cli", "rust_cache_workspace"):
            cache = document["artifacts"][artifact]
            self.assertEqual(
                cache["baseline_cache_fingerprint"], cache["head_cache_fingerprint"]
            )

    def test_policy_change_does_not_hide_a_cache_input_change(self) -> None:
        self.repo.change("scripts/ci/select/select-verification.sh", "#!/bin/sh\nexit 0\n")
        self.repo.change("generated/descriptor.bin", "changed descriptor\n")
        document = self.repo.plan()
        self.assertTrue(all(value["state"] == "unclassified" for value in document["artifacts"].values()))
        for artifact in ("rust_cache_cli", "rust_cache_workspace"):
            cache = document["artifacts"][artifact]
            self.assertNotEqual(
                cache["baseline_cache_fingerprint"], cache["head_cache_fingerprint"]
            )

    def test_unrelated_app_change_does_not_package_rust(self) -> None:
        self.repo.change("apps/dashboard/README.md", "billing-only equivalent\n")
        self.assertEqual(self.states(self.repo.plan()), ("unaffected", "unaffected"))

    def test_go_sdk_only_change_emits_unselected_cw_and_desktop_outputs(self) -> None:
        self.repo.change(
            "libs/sdk-go/environment.go",
            "package codewire\n\nfunc ResizeEnvironment() {}\n",
        )
        document = self.repo.plan()
        self.assertEqual(self.states(document), ("unaffected", "unaffected"))

        with tempfile.TemporaryDirectory(prefix="codewire-plan-adapter-test-") as temporary:
            root = Path(temporary)
            plan_path = root / "plan.json"
            plan_path.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
            completed = subprocess.run(
                [
                    sys.executable,
                    str(PLANNER_PATH.parent / "apply-verification-plan.py"),
                    "--plan",
                    str(plan_path),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        outputs = dict(line.split("=", 1) for line in completed.stdout.splitlines())
        self.assertEqual(outputs["cw_package_selected"], "false")
        self.assertEqual(outputs["desktop_package_selected"], "false")
        self.assertEqual(outputs["workspace_image_selected"], "false")
        self.assertNotIn("selection", outputs)
        self.assertNotIn("selector_version", outputs)
        print(
            "non-Rust planner fixture: cw_package_selected=false "
            "desktop_package_selected=false workspace_image_selected=false"
        )

    def test_missing_cargo_fails_closed_with_diagnostic(self) -> None:
        original_run = subprocess.run

        def run_without_cargo(argv: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess:
            if argv[0] == "cargo":
                raise FileNotFoundError(2, "No such file or directory", "cargo")
            return original_run(argv, *args, **kwargs)

        with mock.patch.object(planner.subprocess, "run", side_effect=run_without_cargo):
            document = planner.plan(self.repo.root, self.repo.base, "HEAD", self.repo.base)

        self.assertEqual(self.states(document), ("unclassified", "unclassified"))
        diagnostic = json.dumps(document["degraded_reasons"], sort_keys=True)
        self.assertIn("command could not run: cargo", diagnostic)
        print(f"missing-Cargo planner fixture fails closed: {diagnostic}")

    def test_candidate_cargo_configuration_fails_closed(self) -> None:
        self.repo.change(".cargo/config.toml", "[net]\noffline = false\n")
        document = self.repo.plan()
        self.assertTrue(document["degraded_reasons"])
        self.assertTrue(all(value["state"] == "unclassified" for value in document["artifacts"].values()))

    def test_candidate_cargo_configuration_symlink_fails_closed(self) -> None:
        self.repo.write("evil.toml", "[net]\noffline = false\n")
        cargo_dir = self.repo.root / ".cargo"
        cargo_dir.mkdir(parents=True, exist_ok=True)
        os.symlink("../evil.toml", cargo_dir / "config.toml")
        self.repo.commit("add symlinked cargo config")
        document = self.repo.plan()
        self.assertTrue(any("Cargo configuration" in reason for reason in document["degraded_reasons"]))
        self.assertTrue(all(value["state"] == "unclassified" for value in document["artifacts"].values()))
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            (tree / "evil.toml").write_text("[net]\noffline = false\n")
            (tree / ".cargo").mkdir()
            os.symlink("../evil.toml", tree / ".cargo" / "config.toml")
            with self.assertRaisesRegex(planner.PlannerError, "Cargo configuration"):
                planner.validate_exported_tree(tree)

    def test_candidate_cargo_directory_symlink_fails_closed(self) -> None:
        self.repo.write("evil_dir/config.toml", "[net]\noffline = false\n")
        os.symlink("evil_dir", self.repo.root / ".cargo")
        self.repo.commit("add symlinked .cargo directory")
        document = self.repo.plan()
        self.assertTrue(any("Cargo configuration" in reason for reason in document["degraded_reasons"]))
        self.assertTrue(all(value["state"] == "unclassified" for value in document["artifacts"].values()))
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            (tree / "evil_dir").mkdir()
            (tree / "evil_dir" / "config.toml").write_text("[net]\noffline = false\n")
            os.symlink("evil_dir", tree / ".cargo")
            with self.assertRaisesRegex(planner.PlannerError, "Cargo configuration"):
                planner.validate_exported_tree(tree)


class LockClosureTests(unittest.TestCase):
    def test_only_reachable_external_lock_records_are_hashed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            (tree / "Cargo.lock").write_text(
                """version = 4

[[package]]
name = "app"
version = "1.0.0"
dependencies = ["normal 2.0.0", "dev-only 9.0.0"]

[[package]]
name = "normal"
version = "2.0.0"
source = "registry+https://example.invalid/index"
checksum = "normal"
dependencies = ["transitive 3.0.0"]

[[package]]
name = "transitive"
version = "3.0.0"
source = "registry+https://example.invalid/index"
checksum = "transitive"

[[package]]
name = "dev-only"
version = "9.0.0"
source = "registry+https://example.invalid/index"
checksum = "dev"
"""
            )
            closure = [
                {
                    "name": "app",
                    "version": "1.0.0",
                    "dependencies": [
                        {"name": "normal", "kind": None, "path": None},
                        {"name": "dev-only", "kind": "dev", "path": None},
                    ],
                }
            ]
            records = planner.reachable_lock_records(tree, "Cargo.lock", closure)
            self.assertEqual([record["name"] for record in records], ["normal", "transitive"])

    def test_ambiguous_lock_reference_fails_closed(self) -> None:
        records = [
            {"name": "same", "version": "1.0.0"},
            {"name": "same", "version": "2.0.0"},
        ]
        with self.assertRaises(planner.PlannerError):
            planner.resolve_lock_reference("same", records)


class FileSetAndCompositeTests(unittest.TestCase):
    def test_file_set_is_deterministic_and_hashes_mode_path_and_content(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            path = tree / "images/base/entrypoint.sh"
            path.parent.mkdir(parents=True)
            path.write_text("#!/bin/sh\n")
            path.chmod(0o755)
            spec = {"kind": "file-set", "inputs": ["images/base/**"]}
            first = planner.file_set_fingerprint(tree, spec)
            second = planner.file_set_fingerprint(tree, spec)
            self.assertEqual(first, second)
            path.chmod(0o644)
            self.assertNotEqual(first.fingerprint, planner.file_set_fingerprint(tree, spec).fingerprint)

    def test_missing_pattern_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(planner.PlannerError):
                planner.file_set_fingerprint(
                    Path(temporary), {"kind": "file-set", "inputs": ["images/base/**"]}
                )

    def test_symlink_input_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            directory = tree / "images/base"
            directory.mkdir(parents=True)
            (directory / "target").write_text("safe\n")
            (directory / "link").symlink_to("target")
            with self.assertRaises(planner.PlannerError):
                planner.file_set_fingerprint(
                    tree, {"kind": "file-set", "inputs": ["images/base/**"]}
                )

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO creation is unavailable")
    def test_special_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            directory = tree / "images/base"
            directory.mkdir(parents=True)
            os.mkfifo(directory / "unexpected")
            with self.assertRaises(planner.PlannerError):
                planner.TreeIndex(tree)

    def test_missing_dependency_and_cycle_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            (tree / "one").write_text("one\n")
            index = planner.TreeIndex(tree)
            missing = {
                "artifacts": {
                    "root": {
                        "kind": "composite",
                        "dependencies": ["absent"],
                        "inputs": ["one"],
                    }
                }
            }
            with self.assertRaises(planner.PlannerError):
                planner.artifact_fingerprint("root", tree, missing, None, index, {})
            cycle = {
                "artifacts": {
                    "one": {"kind": "composite", "dependencies": ["two"], "inputs": ["one"]},
                    "two": {"kind": "composite", "dependencies": ["one"], "inputs": ["one"]},
                }
            }
            with self.assertRaises(planner.PlannerError):
                planner.artifact_fingerprint("one", tree, cycle, None, index, {})


class HostileArchiveTests(unittest.TestCase):
    def archive(self, members: list[tuple[tarfile.TarInfo, bytes]]) -> io.BytesIO:
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for info, content in members:
                archive.addfile(info, io.BytesIO(content) if content else None)
        stream.seek(0)
        return stream

    def test_path_traversal_is_rejected(self) -> None:
        info = tarfile.TarInfo("../escape")
        info.size = 1
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(planner.PlannerError):
                planner.safe_extract_tar(self.archive([(info, b"x")]), Path(temporary))

    def test_escaping_symlink_is_rejected(self) -> None:
        info = tarfile.TarInfo("safe/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../escape"
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(planner.PlannerError):
                planner.safe_extract_tar(self.archive([(info, b"")]), Path(temporary))

    def test_duplicate_path_is_rejected(self) -> None:
        first_info = tarfile.TarInfo("duplicate")
        first_info.size = 1
        second_info = tarfile.TarInfo("duplicate")
        second_info.size = 1
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(planner.PlannerError):
                planner.safe_extract_tar(
                    self.archive([(first_info, b"a"), (second_info, b"b")]), Path(temporary)
                )

    def test_internal_symlink_is_allowed(self) -> None:
        target = tarfile.TarInfo("target")
        target.size = 1
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "target"
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary)
            planner.safe_extract_tar(self.archive([(target, b"x"), (link, b"")]), destination)
            planner.validate_exported_tree(destination)
            self.assertEqual((destination / "link").read_text(), "x")

    def test_git_archive_stream_is_drained_before_the_producer_is_reaped(self) -> None:
        target = tarfile.TarInfo("target")
        target.size = 1
        archive = self.archive([(target, b"x")]).getvalue()

        class ChunkedArchiveStream(io.BytesIO):
            def __init__(self, content: bytes) -> None:
                super().__init__(content)
                self.length = len(content)
                self.drained_before_close = False

            def read(self, size: int = -1) -> bytes:
                return super().read(512 if size < 0 else min(size, 512))

            def close(self) -> None:
                self.drained_before_close = self.tell() == self.length
                super().close()

        class ArchiveProcess:
            def __init__(self, content: bytes) -> None:
                self.stdout = ChunkedArchiveStream(content)
                self.stderr = io.BytesIO()
                self.returncode: int | None = None

            def communicate(self) -> tuple[bytes, bytes]:
                remaining = b"".join(iter(lambda: self.stdout.read(8192), b""))
                stderr = self.stderr.read()
                self.stdout.close()
                self.stderr.close()
                self.returncode = 0 if self.stdout.drained_before_close else -13
                return remaining, stderr

            def kill(self) -> None:
                self.returncode = -9

        process = ArchiveProcess(archive)
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary)
            with mock.patch.object(planner.subprocess, "Popen", return_value=process):
                planner.export_git_tree(Path("."), "HEAD", destination)
            self.assertEqual((destination / "target").read_text(), "x")

        self.assertTrue(process.stdout.drained_before_close)


REPOSITORY_ROOT = PLANNER_PATH.parents[3]
INCLUDE_RE = re.compile(r'\binclude(?:_str|_bytes)?!\(\s*"([^"]+)"\s*,?\s*\)')
SCRIPT_REFERENCE_RE = re.compile(r"scripts/[A-Za-z0-9_./-]+\.(?:sh|py)")


def tracked_files(*patterns: str) -> list[str]:
    return run(["git", "ls-files", "--", *patterns], REPOSITORY_ROOT).splitlines()


class RepositoryEmbedTests(unittest.TestCase):
    """The planner treats scripts/ and .githooks/ as no crate's source.

    A file there is a Rust input only when the graph lists it. These checks
    fail when a crate starts compiling one in, so the author lists it instead
    of the planner silently missing it.
    """

    # Script embeds no shipped binary carries: an example, and a test-only
    # proof inside a #[cfg(test)] module.
    KNOWN_SCRIPT_EMBEDS = {
        (
            "crates/codewire-client/examples/environment-cw-runtime-smoke.rs",
            "scripts/ci/verify/kind/cw_runtime_probe.py",
        ),
        (
            "crates/codewire-local-vmm/src/bin/codewire-local-codex-bridge-smoke.rs",
            "scripts/ci/verify/stock-ssh-workload.sh",
        ),
    }

    def test_no_crate_embeds_a_script_or_hook(self) -> None:
        embedded = set()
        for relative in tracked_files("*.rs"):
            text = (REPOSITORY_ROOT / relative).read_text(errors="replace")
            for target in INCLUDE_RE.findall(text):
                resolved = posixpath.normpath(
                    posixpath.join(posixpath.dirname(relative), target)
                )
                if resolved.split("/", 1)[0] in {"scripts", ".githooks"}:
                    embedded.add((relative, resolved))
        self.assertEqual(embedded, self.KNOWN_SCRIPT_EMBEDS)

    def test_no_build_script_reads_a_script_or_hook(self) -> None:
        build_scripts = tracked_files("build.rs", "*/build.rs")
        self.assertTrue(build_scripts)
        for relative in build_scripts:
            with self.subTest(build_script=relative):
                text = (REPOSITORY_ROOT / relative).read_text(errors="replace")
                self.assertNotRegex(text, r"scripts/|\.githooks")


class ImageDriverInputTests(unittest.TestCase):
    def test_every_script_an_image_build_driver_runs_is_an_input_of_its_images(self) -> None:
        # The drivers' helpers decide how the image is built and named, so a
        # change to one rebuilds the images that driver builds.
        for driver, artifacts in IMAGE_BUILD_DRIVERS.items():
            code = "\n".join(
                line
                for line in (REPOSITORY_ROOT / driver).read_text().splitlines()
                if not line.lstrip().startswith("#")
            )
            scripts = {driver, *SCRIPT_REFERENCE_RE.findall(code)}
            for artifact in artifacts:
                patterns = PRODUCTION_GRAPH["artifacts"][artifact]["inputs"]
                for script in sorted(scripts):
                    with self.subTest(driver=driver, artifact=artifact, script=script):
                        self.assertTrue(
                            any(fnmatch.fnmatchcase(script, pattern) for pattern in patterns),
                            f"{driver} runs {script}, which {artifact} does not list",
                        )


class WorkspacePinCascadeTests(unittest.TestCase):
    def test_normalized_excluded_files_rejects_unsafe_or_duplicate_entries(self) -> None:
        self.assertEqual(planner.normalized_excluded_files({}, "rust-package"), [])
        self.assertEqual(
            planner.normalized_excluded_files(
                {"exclude_files": ["crates/codewire-workspace-image/src/pin.rs"]},
                "rust-package",
            ),
            ["crates/codewire-workspace-image/src/pin.rs"],
        )
        for bad in (
            "not-a-list",
            [""],
            ["/abs/path.rs"],
            ["../escape.rs"],
            ["crates/*/pin.rs"],
            ["a.rs", "a.rs"],
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(planner.PlannerError):
                    planner.normalized_excluded_files({"exclude_files": bad}, "rust-package")

    def test_workspace_pin_does_not_cascade_into_egress_support_or_pod_runtime(self) -> None:
        pin_file = "crates/codewire-workspace-image/src/pin.rs"
        self.assertEqual(
            PRODUCTION_GRAPH["artifacts"]["workspace_cw_binary"].get("exclude_files"),
            [pin_file],
        )
        self.assertEqual(
            PRODUCTION_GRAPH["artifacts"]["cw_runtime_image_asset"].get("exclude_files"),
            [pin_file],
        )
        self.assertNotIn("exclude_files", PRODUCTION_GRAPH["artifacts"]["cw_cli_release_assets"])
        self.assertIn(pin_file, PRODUCTION_GRAPH["artifacts"]["workspace_disk_image"]["inputs"])

        def fingerprinted_paths(doc: dict) -> set[str]:
            found: set[str] = set()
            if isinstance(doc, dict):
                for item in doc.get("files", []):
                    if isinstance(item, dict) and isinstance(item.get("path"), str):
                        found.add(item["path"])
                if isinstance(doc.get("inputs"), dict):
                    found |= fingerprinted_paths(doc["inputs"])
            return found

        # Index tracked files only so untracked .tmp/ scratch FIFOs created by
        # parallel test runs never cause TreeIndex to fail.
        tracked = subprocess.check_output(
            ["git", "-C", str(REPOSITORY_ROOT), "ls-files", "-z"],
        ).split(b"\0")
        entries: dict[str, planner.IndexedPath] = {}
        for raw_rel in tracked:
            if not raw_rel:
                continue
            rel = raw_rel.decode("utf-8")
            full = REPOSITORY_ROOT / rel
            if full.is_symlink():
                entries[rel] = planner.IndexedPath(
                    rel, "symlink", 0o777, planner.sha256_bytes(os.readlink(full).encode())
                )
            elif full.is_file():
                st = full.stat()
                entries[rel] = planner.IndexedPath(
                    rel, "file", st.st_mode & 0o777, planner.sha256_bytes(full.read_bytes())
                )
        tree_index = planner.TreeIndex(REPOSITORY_ROOT, _precomputed_entries=entries)
        cache: dict = {}
        universes: dict = {}
        for unaffected in (
            "egress_node_binary",
            "egress_image",
            "workspace_cw_binary",
            "cw_runtime_image_asset",
            "workspace_image",
            "pod_runtime_image",
            "daemon_image",
            "mesh_image",
            "derp_image",
        ):
            fp = planner.artifact_fingerprint(
                unaffected, REPOSITORY_ROOT, PRODUCTION_GRAPH, None, tree_index, cache,
                cargo_universes=universes,
            )
            self.assertNotIn(
                pin_file,
                fingerprinted_paths(fp.document),
                f"{unaffected} must not fingerprint {pin_file}",
            )
            self.assertNotIn(
                "crates/codewire-workspace-image/pin.sigstore.json",
                fingerprinted_paths(fp.document),
                f"{unaffected} must not fingerprint pin.sigstore.json",
            )
        for affected in ("cw_cli_release_assets", "workspace_disk_image"):
            fp = planner.artifact_fingerprint(
                affected, REPOSITORY_ROOT, PRODUCTION_GRAPH, None, tree_index, cache,
                cargo_universes=universes,
            )
            self.assertIn(
                pin_file,
                fingerprinted_paths(fp.document),
                f"{affected} must still fingerprint {pin_file}",
            )
        ws_disk_paths = fingerprinted_paths(
            planner.artifact_fingerprint(
                "workspace_disk_image", REPOSITORY_ROOT, PRODUCTION_GRAPH, None, tree_index, cache,
                cargo_universes=universes,
            ).document
        )
        self.assertIn("crates/codewire-local-vmm/src/image_disk.rs", ws_disk_paths)
        self.assertIn("scripts/ci/images/workspace-disk.sh", ws_disk_paths)
        self.assertIn("images/workspace-disk/Dockerfile", ws_disk_paths)
        for runtime_only in (
            "Cargo.lock",
            "crates/codewire-daemon/src/service.rs",
            "crates/codewire-access/src/lib.rs",
            "crates/codewire-local-vmm/src/pod_runtime.rs",
            "crates/codewire-workspace-image/pin.sigstore.json",
        ):
            self.assertNotIn(
                runtime_only,
                ws_disk_paths,
                f"workspace_disk_image must not fingerprint runtime-only path {runtime_only}",
            )

    def test_metal_worker_image_fingerprints_all_three_binaries(self) -> None:
        def fingerprinted_paths(doc: dict) -> set[str]:
            found: set[str] = set()
            if isinstance(doc, dict):
                for item in doc.get("files", []):
                    if isinstance(item, dict) and isinstance(item.get("path"), str):
                        found.add(item["path"])
                if isinstance(doc.get("inputs"), dict):
                    found |= fingerprinted_paths(doc["inputs"])
            return found

        tracked = subprocess.check_output(
            ["git", "-C", str(REPOSITORY_ROOT), "ls-files", "-z"],
        ).split(b"\0")
        entries: dict[str, planner.IndexedPath] = {}
        for raw_rel in tracked:
            if not raw_rel:
                continue
            rel = raw_rel.decode("utf-8")
            full = REPOSITORY_ROOT / rel
            if full.is_symlink():
                entries[rel] = planner.IndexedPath(
                    rel, "symlink", 0o777, planner.sha256_bytes(os.readlink(full).encode())
                )
            elif full.is_file():
                st = full.stat()
                entries[rel] = planner.IndexedPath(
                    rel, "file", st.st_mode & 0o777, planner.sha256_bytes(full.read_bytes())
                )
        tree_index = planner.TreeIndex(REPOSITORY_ROOT, _precomputed_entries=entries)
        cache: dict = {}
        universes: dict = {}
        metal_fp = planner.artifact_fingerprint(
            "metal_worker_image",
            REPOSITORY_ROOT,
            PRODUCTION_GRAPH,
            None,
            tree_index,
            cache,
            cargo_universes=universes,
        )
        dep_names = {
            dep["artifact"]
            for dep in metal_fp.document.get("dependencies", [])
            if isinstance(dep, dict) and isinstance(dep.get("artifact"), str)
        }
        self.assertIn("deployments/docker/metal-worker.Dockerfile", fingerprinted_paths(metal_fp.document))
        for dep_name, required_path in (
            ("metal_worker_binary", "crates/codewire-metal-worker/src/main.rs"),
            ("metal_holder_binary", "crates/codewire-metal-holder/src/main.rs"),
            ("metal_vmm_shim_binary", "crates/codewire-metal-vmm-shim/src/main.rs"),
        ):
            self.assertIn(dep_name, dep_names)
            self.assertIn(
                required_path,
                fingerprinted_paths(cache[dep_name].document),
                f"{dep_name} must fingerprint {required_path}",
            )


if __name__ == "__main__":
    unittest.main()
