#!/usr/bin/env python3
"""Hermetic unit tests for scripts/ci/release/check-runtime-image-pins.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/ci/release/check-runtime-image-pins.py"
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64
DIGEST_D = "sha256:" + "d" * 64


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _commit_all(repo: Path, msg: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _write(repo: Path, rel: str, content: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_check(repo: Path, commit: str, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), "--root", str(repo), "--commit", commit, *extra],
        capture_output=True,
        text=True,
        check=False,
    )


def _init_repo(repo: Path) -> str:
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "test")
    _git(repo, "config", "user.email", "test@example.invalid")

    _write(
        repo,
        "Cargo.toml",
        '[workspace]\nmembers = ["crates/*"]\n',
    )
    _write(
        repo,
        "crates/shared-dep/Cargo.toml",
        '[package]\nname = "shared-dep"\nversion = "0.1.0"\n',
    )
    _write(repo, "crates/shared-dep/src/lib.rs", "pub fn shared() {}\n")

    _write(
        repo,
        "crates/codewire-metal-worker/Cargo.toml",
        '[package]\nname = "codewire-metal-worker"\nversion = "0.1.0"\n'
        '[dependencies]\nshared-dep = { path = "../shared-dep" }\n',
    )
    _write(repo, "crates/codewire-metal-worker/src/lib.rs", "pub fn worker() {}\n")
    _write(repo, "crates/codewire-metal-worker/tests/it.rs", "#[test] fn t() {}\n")

    _write(
        repo,
        "crates/codewire-cli-bin/Cargo.toml",
        '[package]\nname = "codewire-cli-bin"\nversion = "0.1.0"\n'
        '[dependencies]\ncodewire-cli = { path = "../codewire-cli" }\n',
    )
    _write(repo, "crates/codewire-cli-bin/src/main.rs", "fn main() {}\n")

    _write(
        repo,
        "crates/codewire-cli/Cargo.toml",
        '[package]\nname = "codewire-cli"\nversion = "0.1.0"\n',
    )
    _write(repo, "crates/codewire-cli/src/lib.rs", "pub fn cli() {}\n")

    _write(
        repo,
        "crates/unrelated/Cargo.toml",
        '[package]\nname = "unrelated"\nversion = "0.1.0"\n',
    )
    _write(repo, "crates/unrelated/src/lib.rs", "pub fn unrelated() {}\n")

    _write(
        repo,
        "Cargo.lock",
        """version = 4

[[package]]
name = "shared-dep"
version = "0.1.0"

[[package]]
name = "codewire-metal-worker"
version = "0.1.0"
dependencies = [
 "shared-dep",
]

[[package]]
name = "codewire-cli"
version = "0.1.0"

[[package]]
name = "codewire-cli-bin"
version = "0.1.0"
dependencies = [
 "codewire-cli",
]

[[package]]
name = "unrelated"
version = "0.1.0"
""",
    )
    _write(repo, "deployments/docker/metal-worker.Dockerfile", "FROM scratch\n")
    _write(repo, "images/pod-runtime/Dockerfile", "FROM scratch\n")
    _write(repo, "crates/codewire-workspace-image/src/pin.rs", 'pub const DIGEST: &str = "a";\n')

    graph = {
        "artifacts": {
            "metal_worker_binary": {
                "kind": "rust-package",
                "manifest": "Cargo.toml",
                "package": "codewire-metal-worker",
                "lockfile": "Cargo.lock",
                "explicit_inputs": ["rust-toolchain.toml"],
            },
            "workspace_cw_binary": {
                "kind": "rust-package",
                "manifest": "Cargo.toml",
                "package": "codewire-cli-bin",
                "lockfile": "Cargo.lock",
                "explicit_inputs": ["rust-toolchain.toml"],
                "exclude_files": ["crates/codewire-workspace-image/src/pin.rs"],
            },
            "metal_worker_image": {
                "kind": "composite",
                "dependencies": ["metal_worker_binary"],
                "inputs": ["deployments/docker/metal-worker.Dockerfile"],
            },
            "pod_runtime_image": {
                "kind": "composite",
                "dependencies": ["workspace_cw_binary"],
                "inputs": ["images/pod-runtime/**"],
            },
        }
    }
    _write(repo, "scripts/ci/plan/artifact-graph.json", json.dumps(graph, indent=2) + "\n")
    _write(
        repo,
        "deployments/k8s/metal-worker/kustomization.yaml",
        "apiVersion: kustomize.config.k8s.io/v1alpha1\n"
        "kind: Component\n\n"
        "images:\n"
        "  - name: git.example.com/codewire/metal-worker\n"
        f"    digest: {DIGEST_A}\n",
    )
    _write(repo, "deployments/k8s/orchestration/pod-runtime-image.digest", f"{DIGEST_B}\n")
    return _commit_all(repo, "initial pins")


class RuntimeImagePinsTest(unittest.TestCase):
    def test_fresh_and_unrelated_changes_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            base_sha = _init_repo(repo)
            res = _run_check(repo, base_sha)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("runtime-pins: OK:", res.stdout)

            # Unrelated crate, docs, integration test, and excluded pin file do not stale runtime pins.
            _write(repo, "crates/unrelated/src/lib.rs", "pub fn unrelated() { let _ = 1; }\n")
            _write(repo, "crates/codewire-metal-worker/tests/it.rs", "#[test] fn t2() {}\n")
            _write(repo, "crates/codewire-workspace-image/src/pin.rs", 'pub const DIGEST: &str = "b";\n')
            _write(repo, "docs/README.md", "docs update\n")
            sha = _commit_all(repo, "unrelated changes")

            res = _run_check(repo, sha)
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_stale_metal_worker_and_transitive_dep_and_escape_hatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)

            # Transitive dependency of codewire-metal-worker changes -> stale.
            _write(repo, "crates/shared-dep/src/lib.rs", "pub fn shared() { let _ = 2; }\n")
            sha = _commit_all(repo, "change shared-dep")

            res = _run_check(repo, sha)
            self.assertEqual(res.returncode, 1)
            self.assertIn("runtime-pin-stale", res.stderr)
            self.assertIn("cw-metal-worker", res.stderr)
            self.assertIn("crates/shared-dep/src/lib.rs", res.stderr)
            self.assertNotIn("pod-runtime (", res.stderr)

            # Escape hatch warns and exits 0.
            warn_res = _run_check(repo, sha, "--allow-stale")
            self.assertEqual(warn_res.returncode, 0, warn_res.stderr)
            self.assertIn("WARN:", warn_res.stderr)
            self.assertIn("cw-metal-worker", warn_res.stderr)

            # Bumping the cw-metal-worker pin restores freshness.
            _write(
                repo,
                "deployments/k8s/metal-worker/kustomization.yaml",
                "apiVersion: kustomize.config.k8s.io/v1alpha1\n"
                "kind: Component\n\n"
                "images:\n"
                "  - name: git.example.com/codewire/metal-worker\n"
                f"    digest: {DIGEST_C}\n",
            )
            bumped_sha = _commit_all(repo, "bump cw-metal-worker pin")
            res = _run_check(repo, bumped_sha)
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_stale_pod_runtime_source_and_dockerfile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)

            _write(repo, "images/pod-runtime/Dockerfile", "FROM scratch\nENV A=1\n")
            sha = _commit_all(repo, "update pod-runtime Dockerfile")

            res = _run_check(repo, sha)
            self.assertEqual(res.returncode, 1)
            self.assertIn("runtime-pin-stale", res.stderr)
            self.assertIn("pod-runtime", res.stderr)
            self.assertIn("images/pod-runtime/Dockerfile", res.stderr)

            _write(repo, "deployments/k8s/orchestration/pod-runtime-image.digest", f"{DIGEST_D}\n")
            bumped_sha = _commit_all(repo, "bump pod-runtime pin")
            res = _run_check(repo, bumped_sha)
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_cargo_lock_closure_precision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)

            # Updating unrelated package in Cargo.lock does not stale runtime pins.
            lock = (repo / "Cargo.lock").read_text(encoding="utf-8")
            _write(
                repo,
                "Cargo.lock",
                lock.replace('name = "unrelated"\nversion = "0.1.0"', 'name = "unrelated"\nversion = "0.2.0"'),
            )
            sha_ok = _commit_all(repo, "bump unrelated in Cargo.lock")
            self.assertEqual(_run_check(repo, sha_ok).returncode, 0)

            # Updating shared-dep in Cargo.lock stales cw-metal-worker.
            lock2 = (repo / "Cargo.lock").read_text(encoding="utf-8")
            _write(
                repo,
                "Cargo.lock",
                lock2.replace('name = "shared-dep"\nversion = "0.1.0"', 'name = "shared-dep"\nversion = "0.2.0"'),
            )
            sha_stale = _commit_all(repo, "bump shared-dep in Cargo.lock")
            res = _run_check(repo, sha_stale)
            self.assertEqual(res.returncode, 1)
            self.assertIn("Cargo.lock (codewire-metal-worker dependency closure)", res.stderr)

    def test_unpinned_fails_closed_even_with_allow_stale(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)
            _write(repo, "deployments/k8s/orchestration/pod-runtime-image.digest", "unpinned\n")
            sha = _commit_all(repo, "unpin pod-runtime")

            res = _run_check(repo, sha, "--allow-stale")
            self.assertEqual(res.returncode, 1)
            self.assertIn("runtime-pin-invalid", res.stderr)

    def _add_runtime_parts_fixture(self, repo: Path) -> str:
        _write(repo, "scripts/ci/release/build-runtime-cloud-hypervisor.sh", "#!/bin/sh\necho ch\n")
        _write(repo, "scripts/ci/release/cloud-hypervisor-patches/0001.patch", "patch 1\n")
        _write(repo, "scripts/ci/release/igvm-stage0/src/lib.rs", "pub fn stage0() {}\n")
        _write(repo, "scripts/dev/macos-git-tool.py", "print('git')\n")
        _write(
            repo,
            "scripts/ci/release/local-runtime-sources.json",
            json.dumps(
                {
                    "linux_runtime": {
                        "cloud_hypervisor": {"version": "v55.0"},
                        "igvm_stage0": {"version": "v1"},
                    },
                    "sources": {
                        "git": {"version": "2.48.0"},
                    },
                },
                indent=2,
            )
            + "\n",
        )
        _write(
            repo,
            "scripts/ci/release/local_runtime_parts.py",
            'CH_BASE = ("scripts/ci/release/build-runtime-cloud-hypervisor.sh",)\n'
            "PARTS = {\n"
            '    "cloud-hypervisor-x86_64": {\n'
            '        "files": CH_BASE + ("scripts/ci/release/cloud-hypervisor-patches/0001.patch",),\n'
            '        "pins": (("linux_runtime", "cloud_hypervisor"),),\n'
            '        "host": False,\n'
            "    },\n"
            '    "igvm-stage0-x86_64": {\n'
            '        "files": (),\n'
            '        "trees": ("scripts/ci/release/igvm-stage0/",),\n'
            '        "pins": (("linux_runtime", "igvm_stage0"),),\n'
            '        "host": False,\n'
            "    },\n"
            '    "git-macos": {\n'
            '        "files": ("scripts/dev/macos-git-tool.py",),\n'
            '        "pins": (("sources", "git"),),\n'
            '        "host": True,\n'
            "    },\n"
            "}\n"
            'SIDE_PARTS = {\n'
            '    "linux": ("cloud-hypervisor-x86_64", "igvm-stage0-x86_64"),\n'
            '    "macos": ("git-macos",),\n'
            "}\n",
        )
        # Pin pod-runtime at this commit so all runtime-part recipes start matching the pin.
        _write(repo, "deployments/k8s/orchestration/pod-runtime-image.digest", f"{DIGEST_C}\n")
        return _commit_all(repo, "add runtime parts fixture and pin pod-runtime")

    def test_pod_runtime_deferred_when_linux_runtime_part_recipe_changed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)
            self._add_runtime_parts_fixture(repo)

            # Change both pod-runtime Rust source and a Linux runtime-part recipe (CH patch).
            _write(repo, "crates/codewire-cli/src/lib.rs", "pub fn cli() { let _ = 1; }\n")
            _write(repo, "scripts/ci/release/cloud-hypervisor-patches/0001.patch", "patch 1 v2\n")
            sha_ch = _commit_all(repo, "update cli and CH patch")

            res = _run_check(repo, sha_ch)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("runtime-pins: OK:", res.stdout)
            self.assertIn("pod-runtime refresh deferred", res.stdout)
            self.assertIn("cloud-hypervisor-x86_64", res.stdout)

            # Stale cw-metal-worker MUST STILL FAIL even while pod-runtime is deferred.
            _write(repo, "crates/codewire-metal-worker/src/lib.rs", "pub fn worker() { let _ = 9; }\n")
            sha_worker_stale = _commit_all(repo, "stale metal-worker alongside CH change")
            res_worker = _run_check(repo, sha_worker_stale)
            self.assertEqual(res_worker.returncode, 1)
            self.assertIn("runtime-pin-stale", res_worker.stderr)
            self.assertIn("cw-metal-worker", res_worker.stderr)
            self.assertNotIn("pod-runtime (", res_worker.stderr)

            # Bumping cw-metal-worker restores pass while pod-runtime remains deferred.
            _write(
                repo,
                "deployments/k8s/metal-worker/kustomization.yaml",
                "apiVersion: kustomize.config.k8s.io/v1alpha1\n"
                "kind: Component\n\n"
                "images:\n"
                "  - name: git.example.com/codewire/metal-worker\n"
                f"    digest: {DIGEST_D}\n",
            )
            sha_worker_fresh = _commit_all(repo, "bump cw-metal-worker pin")
            res_ok = _run_check(repo, sha_worker_fresh)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("cloud-hypervisor-x86_64", res_ok.stdout)

            # Reverting the CH patch back to the pinned recipe re-enables strict pod-runtime blocking.
            _write(repo, "scripts/ci/release/cloud-hypervisor-patches/0001.patch", "patch 1\n")
            sha_reverted = _commit_all(repo, "revert CH patch")
            res_rev = _run_check(repo, sha_reverted)
            self.assertEqual(res_rev.returncode, 1)
            self.assertIn("runtime-pin-stale", res_rev.stderr)
            self.assertIn("pod-runtime", res_rev.stderr)

            # Changing a tree-backed Linux runtime part (igvm-stage0-x86_64) also defers pod-runtime.
            _write(repo, "scripts/ci/release/igvm-stage0/src/lib.rs", "pub fn stage0() { let _ = 2; }\n")
            sha_igvm = _commit_all(repo, "update igvm stage0 tree")
            res_igvm = _run_check(repo, sha_igvm)
            self.assertEqual(res_igvm.returncode, 0, res_igvm.stderr)
            self.assertIn("igvm-stage0-x86_64", res_igvm.stdout)

    def test_pod_runtime_still_blocked_on_unchanged_or_macos_only_runtime_parts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)
            self._add_runtime_parts_fixture(repo)

            # Changing only a macOS runtime part does NOT unblock pod-runtime staleness.
            _write(repo, "crates/codewire-cli/src/lib.rs", "pub fn cli() { let _ = 2; }\n")
            _write(repo, "scripts/dev/macos-git-tool.py", "print('git v2')\n")
            _write(
                repo,
                "scripts/ci/release/local-runtime-sources.json",
                json.dumps(
                    {
                        "linux_runtime": {
                            "cloud_hypervisor": {"version": "v55.0"},
                            "igvm_stage0": {"version": "v1"},
                        },
                        "sources": {
                            "git": {"version": "2.49.0"},
                        },
                    },
                    indent=2,
                )
                + "\n",
            )
            sha_macos = _commit_all(repo, "change cli and macos-only runtime part")

            res = _run_check(repo, sha_macos)
            self.assertEqual(res.returncode, 1)
            self.assertIn("runtime-pin-stale", res.stderr)
            self.assertIn("pod-runtime", res.stderr)

            # Invalid pod-runtime pin still fails closed even if a Linux runtime part changes.
            _write(repo, "scripts/ci/release/cloud-hypervisor-patches/0001.patch", "patch 1 v3\n")
            _write(repo, "deployments/k8s/orchestration/pod-runtime-image.digest", "unpinned\n")
            sha_invalid = _commit_all(repo, "unpin pod-runtime with CH change")
            res_inv = _run_check(repo, sha_invalid)
            self.assertEqual(res_inv.returncode, 1)
            self.assertIn("runtime-pin-invalid", res_inv.stderr)

    def test_pod_runtime_deferred_when_pin_merged_after_unreleased_runtime_part_change(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)
            sha_rel = self._add_runtime_parts_fixture(repo)
            _git(repo, "-c", "tag.gpgsign=false", "tag", "v0.4.130", sha_rel)

            # Change a Linux runtime-part recipe after v0.4.130 (uncached until v0.4.131).
            _write(repo, "scripts/ci/release/cloud-hypervisor-patches/0001.patch", "patch 1 d5\n")
            _commit_all(repo, "update CH patch after v0.4.130")

            # An older pod-runtime pin PR merges AFTER the CH patch change, so pin_commit's
            # tree already contains the uncached CH recipe.
            _write(repo, "deployments/k8s/orchestration/pod-runtime-image.digest", f"{DIGEST_D}\n")
            _commit_all(repo, "merge older pod-runtime pin PR after CH change")

            # A subsequent commit modifies pod-runtime inputs; pod-runtime MUST still be deferred
            # because v0.4.130 does not have the new CH recipe in R2 runtime-parts.
            _write(repo, "crates/codewire-cli/src/lib.rs", "pub fn cli() { let _ = 42; }\n")
            sha_candidate = _commit_all(repo, "update cli after pin merge")

            res = _run_check(repo, sha_candidate)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("runtime-pins: OK:", res.stdout)
            self.assertIn("pod-runtime refresh deferred", res.stdout)
            self.assertIn("cloud-hypervisor-x86_64", res.stdout)

            # A local tag pointing directly at the candidate commit must not mask the deferral.
            _git(repo, "-c", "tag.gpgsign=false", "tag", "v0.4.131", sha_candidate)
            res_same_tag = _run_check(repo, sha_candidate)
            self.assertEqual(res_same_tag.returncode, 0, res_same_tag.stderr)
            self.assertIn("cloud-hypervisor-x86_64", res_same_tag.stdout)

            # Once v0.4.131 is strictly before a later commit, the new CH recipe is populated
            # in R2 and stale pod-runtime MUST fail closed again.
            _write(repo, "crates/codewire-cli/src/lib.rs", "pub fn cli() { let _ = 43; }\n")
            sha_after_rel = _commit_all(repo, "update cli after v0.4.131")
            res_after = _run_check(repo, sha_after_rel)
            self.assertEqual(res_after.returncode, 1)
            self.assertIn("runtime-pin-stale", res_after.stderr)
            self.assertIn("pod-runtime", res_after.stderr)


if __name__ == "__main__":
    unittest.main()
