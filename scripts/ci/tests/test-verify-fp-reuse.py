#!/usr/bin/env python3
"""Unit tests for component-fingerprint.py and verify-fp-reuse.py (#8904)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
TMP_BASE = ROOT / ".tmp"
TMP_BASE.mkdir(parents=True, exist_ok=True)
FP_SCRIPT = ROOT / "scripts/ci/images/component-fingerprint.py"
REUSE_SCRIPT = ROOT / "scripts/ci/images/verify-fp-reuse.py"
EXPECTED_SCANNER = "47a53e3035dbbd040f3249bd2ac858617a7c8fd7"
REGISTRY = "registry.example.invalid"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> tuple[str, str, str]:
    """Create a synthetic git repo with base -> head and an unrelated side commit."""
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.invalid")

    (repo / "scripts/ci/plan").mkdir(parents=True, exist_ok=True)
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src/app.txt").write_text("v1\n", encoding="utf-8")

    graph = {
        "schema": "codewire.ci-artifact-graph/v1",
        "policy_files": [],
        "non_artifact_inputs": [],
        "artifacts": {
            name: {"kind": "file-set", "inputs": ["src/app.txt"]}
            for name in (
                "dashboard_image",
                "derp_image",
                "daemon_image",
                "services_image",
                "mesh_image",
                "pod_runtime_image",
                "metal_worker_image",
                "egress_image",
                "kvm_device_plugin_image",
                "workspace_image",
                "workspace_disk_image",
                "trustee_custody_image",
            )
        },
    }
    (repo / "scripts/ci/plan/artifact-graph.json").write_text(
        json.dumps(graph, indent=2) + "\n", encoding="utf-8"
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "src/app.txt").write_text("v2\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "head")
    head_sha = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-q", "-b", "side", base_sha)
    (repo / "src/app.txt").write_text("side\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "side")
    side_sha = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-q", "main")
    return base_sha, head_sha, side_sha


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(stat.S_IRWXU)


class ComponentFingerprintTests(unittest.TestCase):
    def test_deterministic_compute_and_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cw-fp-test-", dir=TMP_BASE) as tmp:
            repo = Path(tmp) / "repo"
            base_sha, head_sha, _ = _init_git_repo(repo)

            first = subprocess.run(
                [sys.executable, str(FP_SCRIPT), "compute", "--repo", str(repo), "--commit", head_sha],
                capture_output=True,
                text=True,
                check=True,
            )
            second = subprocess.run(
                [sys.executable, str(FP_SCRIPT), "compute", "--repo", str(repo), "--commit", head_sha],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(first.stdout, second.stdout)
            fps = json.loads(first.stdout)
            self.assertEqual(len(fps), 11)
            for value in fps.values():
                self.assertEqual(len(value), 64)

            base_run = subprocess.run(
                [
                    sys.executable,
                    str(FP_SCRIPT),
                    "compute",
                    "--repo",
                    str(repo),
                    "--commit",
                    base_sha,
                    "--component",
                    "dashboard",
                    "--raw",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotEqual(base_run.stdout.strip(), fps["dashboard"])

            manifest_path = Path(tmp) / "manifest.json"
            manifest_doc = {
                "source": {"sha": head_sha},
                "images": {name: {"inputFingerprint": fp} for name, fp in fps.items()},
            }
            manifest_path.write_text(json.dumps(manifest_doc), encoding="utf-8")

            ok = subprocess.run(
                [
                    sys.executable,
                    str(FP_SCRIPT),
                    "verify",
                    "--repo",
                    str(repo),
                    "--manifest",
                    str(manifest_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

            # Tamper one fingerprint and confirm fail-closed rejection.
            manifest_doc["images"]["pod-runtime"]["inputFingerprint"] = "0" * 64
            manifest_path.write_text(json.dumps(manifest_doc), encoding="utf-8")
            bad = subprocess.run(
                [
                    sys.executable,
                    str(FP_SCRIPT),
                    "verify",
                    "--repo",
                    str(repo),
                    "--manifest",
                    str(manifest_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("pod-runtime", bad.stderr)

    def test_test_only_paths_do_not_change_fp_while_production_inputs_do(self) -> None:
        """Prove (#8904):
        (a) editing pure test files (crates/*/tests/**, #[cfg(test)]-only src
            modules including dual-root lib.rs+main.rs crates) does not change
            production image fingerprints;
        (b) editing any production .rs, Cargo.toml, Cargo.lock, migration,
            Dockerfile, or production-included file under tests/ DOES change
            the fingerprint.
        """
        with tempfile.TemporaryDirectory(prefix="cw-fp-excl-", dir=TMP_BASE) as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir(parents=True, exist_ok=True)
            _git(repo, "init", "-q", "-b", "main")
            _git(repo, "config", "user.name", "Test")
            _git(repo, "config", "user.email", "test@example.invalid")

            files = {
                "Cargo.toml": '[workspace]\nmembers = ["crates/app"]\nresolver = "2"\n',
                "Cargo.lock": 'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n',
                "deployments/docker/app.Dockerfile": "FROM scratch\nCOPY . /src\n",
                "crates/app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n',
                "crates/app/migrations/0001_init.sql": "CREATE TABLE t (id INT);\n",
                "crates/app/src/lib.rs": (
                    "pub mod desktop;\n"
                    "#[cfg(test)]\nmod unit_tests;\n"
                    'pub const SCHEMA: &str = include_str!("../tests/data/prod_included.sql");\n'
                ),
                "crates/app/src/main.rs": "fn main() {}\n",
                "crates/app/src/desktop.rs": "#[cfg(test)]\nmod lifecycle_tests;\npub fn run() {}\n",
                "crates/app/src/desktop/lifecycle_tests.rs": "#[test] fn desktop_v1() {}\n",
                "crates/app/src/unit_tests.rs": "#[test] fn unit_v1() {}\n",
                "crates/app/tests/integration.rs": "#[test] fn integration_v1() {}\n",
                "crates/app/tests/data/prod_included.sql": "SELECT 1;\n",
            }
            for rel, content in files.items():
                target = repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

            graph = {
                "schema": "codewire.ci-artifact-graph/v1",
                "policy_files": [],
                "non_artifact_inputs": [],
                "artifacts": {
                    name: {
                        "kind": "file-set",
                        "inputs": [
                            "Cargo.toml",
                            "Cargo.lock",
                            "crates/**",
                            "deployments/docker/app.Dockerfile",
                        ],
                    }
                    for name in (
                        "dashboard_image",
                        "derp_image",
                        "daemon_image",
                        "services_image",
                        "mesh_image",
                        "pod_runtime_image",
                        "metal_worker_image",
                        "egress_image",
                        "kvm_device_plugin_image",
                        "workspace_image",
                        "workspace_disk_image",
                        "trustee_custody_image",
                    )
                },
            }
            graph_path = repo / "scripts/ci/plan/artifact-graph.json"
            graph_path.parent.mkdir(parents=True, exist_ok=True)
            graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            def fp_at(rev: str) -> str:
                return subprocess.run(
                    [
                        sys.executable,
                        str(FP_SCRIPT),
                        "compute",
                        "--repo",
                        str(repo),
                        "--commit",
                        rev,
                        "--component",
                        "services",
                        "--raw",
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()

            base_fp = fp_at(base_sha)

            # (a) Pure test-only edits must NOT change the production image fingerprint.
            for rel, updated in (
                ("crates/app/tests/integration.rs", "#[test] fn integration_v2() {}\n"),
                ("crates/app/src/desktop/lifecycle_tests.rs", "#[test] fn desktop_v2() {}\n"),
                ("crates/app/src/unit_tests.rs", "#[test] fn unit_v2() {}\n"),
            ):
                _git(repo, "checkout", "-q", base_sha)
                (repo / rel).write_text(updated, encoding="utf-8")
                _git(repo, "add", "-A")
                _git(repo, "commit", "-q", "-m", f"test-only edit {rel}")
                self.assertEqual(
                    fp_at("HEAD"),
                    base_fp,
                    f"pure test-only edit to {rel} unexpectedly changed fingerprint",
                )

            # (b) Production inputs MUST change the fingerprint.
            for rel, updated in (
                ("crates/app/src/desktop.rs", "#[cfg(test)]\nmod lifecycle_tests;\npub fn run() { let _ = 1; }\n"),
                ("crates/app/Cargo.toml", '[package]\nname = "app"\nversion = "0.1.1"\nedition = "2021"\n'),
                ("Cargo.lock", 'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.1"\n'),
                ("crates/app/migrations/0001_init.sql", "CREATE TABLE t (id BIGINT);\n"),
                ("deployments/docker/app.Dockerfile", "FROM scratch\nCOPY . /src\nENV X=1\n"),
                ("crates/app/tests/data/prod_included.sql", "SELECT 2;\n"),
            ):
                _git(repo, "checkout", "-q", base_sha)
                (repo / rel).write_text(updated, encoding="utf-8")
                _git(repo, "add", "-A")
                _git(repo, "commit", "-q", "-m", f"prod edit {rel}")
                self.assertNotEqual(
                    fp_at("HEAD"),
                    base_fp,
                    f"production edit to {rel} failed to change fingerprint",
                )


class VerifyFpReuseTests(unittest.TestCase):
    def _run_check(
        self,
        tmp: Path,
        *,
        repo: Path,
        family: str,
        head_sha: str,
        tag_stdout: str | None,
        tag_rc: int = 0,
        fingerprint: str = "a" * 64,
        digest_override: str | None = None,
        main_sig_entries: list[dict] | None = None,
        main_sig_rc: int = 0,
        os_scan_entries: list[dict] | None = None,
        os_scan_rc: int = 0,
        strict: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        pub_key = tmp / "runtime.pub"
        pub_key.write_text("-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n", encoding="utf-8")

        resolver = tmp / "tag-resolver.sh"
        _write_executable(
            resolver,
            "#!/usr/bin/env bash\n"
            f"if [[ {tag_rc} -ne 0 ]]; then echo 'manifest unknown' >&2; exit {tag_rc}; fi\n"
            f"printf '%s\\n' '{tag_stdout or ''}'\n",
        )

        main_json = json.dumps(main_sig_entries if main_sig_entries is not None else [])
        scan_json = json.dumps(os_scan_entries if os_scan_entries is not None else [])
        cosign = tmp / "fake-cosign.py"
        _write_executable(
            cosign,
            f"#!{sys.executable}\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "if 'dev.codewire.os-scan=pass' in args:\n"
            f"    if {os_scan_rc} != 0:\n"
            "        sys.stderr.write('no os-scan signature\\n')\n"
            f"        sys.exit({os_scan_rc})\n"
            f"    print({scan_json!r})\n"
            "    sys.exit(0)\n"
            f"if {main_sig_rc} != 0:\n"
            "    sys.stderr.write('signature mismatch\\n')\n"
            f"    sys.exit({main_sig_rc})\n"
            f"print({main_json!r})\n",
        )

        env = os.environ.copy()
        env["CODEWIRE_IMAGE_REGISTRY"] = REGISTRY
        env["CODEWIRE_FP_TAG_RESOLVER"] = str(resolver)
        env["CODEWIRE_COSIGN_BIN"] = str(cosign)
        cmd = [
            sys.executable,
            str(REUSE_SCRIPT),
            "check",
            "--family",
            family,
            "--fingerprint",
            fingerprint,
            "--head-sha",
            head_sha,
            "--public-key",
            str(pub_key),
            "--repo",
            str(repo),
        ]
        if digest_override is not None:
            cmd.extend(["--digest", digest_override])
        if strict:
            cmd.append("--strict")
        return subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)

    def test_happy_path_reusable_and_workspace_disk_exempt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cw-reuse-ok-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            base_sha, head_sha, _ = _init_git_repo(repo)
            digest = "sha256:" + "1" * 64

            proc = self._run_check(
                tmp,
                repo=repo,
                family="cw-egress",
                head_sha=head_sha,
                tag_stdout=digest,
                main_sig_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "egress",
                            "dev.codewire.verified": "main-ci",
                            "dev.codewire.source-sha": base_sha,
                        }
                    }
                ],
                os_scan_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "egress",
                            "dev.codewire.os-scan": "pass",
                            "dev.codewire.os-scan-scanner": EXPECTED_SCANNER,
                            "dev.codewire.os-scan-db-built": "2026-12-27T18:00:00Z",
                        }
                    }
                ],
                strict=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertTrue(out["reusable"])
            self.assertEqual(out["digest"], digest)
            self.assertEqual(out["builtFromSha"], base_sha)
            self.assertEqual(out["osScan"]["status"], "pass")

            # workspace-disk is exempt from OS-scan and still reusable.
            disk_proc = self._run_check(
                tmp,
                repo=repo,
                family="workspace-disk",
                head_sha=head_sha,
                tag_stdout=digest,
                main_sig_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "workspace-disk",
                            "dev.codewire.verified": "main-ci",
                            "dev.codewire.source-sha": head_sha,
                        }
                    }
                ],
                os_scan_rc=1,
                strict=True,
            )
            self.assertEqual(disk_proc.returncode, 0, disk_proc.stderr)
            disk_out = json.loads(disk_proc.stdout)
            self.assertTrue(disk_out["reusable"])
            self.assertEqual(disk_out["osScan"]["status"], "not-applicable")

    def test_workspace_optional_os_scan_behavior(self) -> None:
        """workspace is scanned credential-free in support-images.yaml without a
        Cosign os-scan=pass signature: absent attestation records not-applicable,
        valid attestation records pass, and stale attestation fails closed.
        """
        with tempfile.TemporaryDirectory(prefix="cw-reuse-ws-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            base_sha, head_sha, _ = _init_git_repo(repo)
            digest = "sha256:" + "5" * 64
            main_sig = [
                {
                    "optional": {
                        "dev.codewire.image-family": "workspace",
                        "dev.codewire.verified": "main-ci",
                        "dev.codewire.source-sha": base_sha,
                    }
                }
            ]

            # 1. Missing os-scan=pass signature -> reusable with not-applicable.
            no_scan = self._run_check(
                tmp,
                repo=repo,
                family="workspace",
                head_sha=head_sha,
                tag_stdout=digest,
                main_sig_entries=main_sig,
                os_scan_rc=1,
                strict=True,
            )
            self.assertEqual(no_scan.returncode, 0, no_scan.stderr)
            no_scan_out = json.loads(no_scan.stdout)
            self.assertTrue(no_scan_out["reusable"])
            self.assertEqual(
                no_scan_out["osScan"],
                {"status": "not-applicable", "scanner": "none", "dbBuilt": None},
            )

            # 2. Valid os-scan=pass signature -> reusable with pass metadata.
            with_scan = self._run_check(
                tmp,
                repo=repo,
                family="workspace",
                head_sha=head_sha,
                tag_stdout=digest,
                main_sig_entries=main_sig,
                os_scan_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "workspace",
                            "dev.codewire.os-scan": "pass",
                            "dev.codewire.os-scan-scanner": EXPECTED_SCANNER,
                            "dev.codewire.os-scan-db-built": "2026-12-28T02:00:00Z",
                        }
                    }
                ],
                strict=True,
            )
            self.assertEqual(with_scan.returncode, 0, with_scan.stderr)
            with_scan_out = json.loads(with_scan.stdout)
            self.assertTrue(with_scan_out["reusable"])
            self.assertEqual(with_scan_out["osScan"]["status"], "pass")

            # 3. Stale os-scan=pass signature -> still fails closed.
            stale_scan = self._run_check(
                tmp,
                repo=repo,
                family="workspace",
                head_sha=head_sha,
                tag_stdout=digest,
                main_sig_entries=main_sig,
                os_scan_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "workspace",
                            "dev.codewire.os-scan": "pass",
                            "dev.codewire.os-scan-scanner": "9" * 40,
                            "dev.codewire.os-scan-db-built": "2026-12-28T02:00:00Z",
                        }
                    }
                ],
                strict=True,
            )
            self.assertEqual(stale_scan.returncode, 1)
            self.assertEqual(json.loads(stale_scan.stdout)["reason"], "stale_os_scan")

            # 4. Missing main-ci Cosign signature -> still fails closed.
            no_main = self._run_check(
                tmp,
                repo=repo,
                family="workspace",
                head_sha=head_sha,
                tag_stdout=digest,
                main_sig_rc=1,
                os_scan_rc=1,
                strict=True,
            )
            self.assertEqual(no_main.returncode, 1)
            self.assertEqual(json.loads(no_main.stdout)["reason"], "cosign_mismatch")

    def test_fail_closed_on_missing_tag_cosign_ancestor_and_stale_scanner(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cw-reuse-fail-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            base_sha, head_sha, side_sha = _init_git_repo(repo)
            digest = "sha256:" + "2" * 64

            # 1. Missing tag
            missing = self._run_check(
                tmp,
                repo=repo,
                family="pod-runtime",
                head_sha=head_sha,
                tag_stdout=None,
                tag_rc=3,
                strict=True,
            )
            self.assertEqual(missing.returncode, 1)
            self.assertEqual(json.loads(missing.stdout)["reason"], "missing_tag")

            # 2. Cosign signature mismatch
            bad_cosign = self._run_check(
                tmp,
                repo=repo,
                family="pod-runtime",
                head_sha=head_sha,
                tag_stdout=digest,
                main_sig_rc=1,
                strict=True,
            )
            self.assertEqual(bad_cosign.returncode, 1)
            self.assertEqual(json.loads(bad_cosign.stdout)["reason"], "cosign_mismatch")

            # 3. Non-ancestor builtFromSha (side branch commit)
            non_ancestor = self._run_check(
                tmp,
                repo=repo,
                family="pod-runtime",
                head_sha=head_sha,
                tag_stdout=digest,
                main_sig_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "pod-runtime",
                            "dev.codewire.verified": "main-ci",
                            "dev.codewire.source-sha": side_sha,
                        }
                    }
                ],
                strict=True,
            )
            self.assertEqual(non_ancestor.returncode, 1)
            self.assertEqual(json.loads(non_ancestor.stdout)["reason"], "not_ancestor")

            # 4. Stale OS-scan scanner revision
            stale_scan = self._run_check(
                tmp,
                repo=repo,
                family="pod-runtime",
                head_sha=head_sha,
                tag_stdout=digest,
                main_sig_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "pod-runtime",
                            "dev.codewire.verified": "main-ci",
                            "dev.codewire.source-sha": base_sha,
                        }
                    }
                ],
                os_scan_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "pod-runtime",
                            "dev.codewire.os-scan": "pass",
                            "dev.codewire.os-scan-scanner": "9" * 40,
                            "dev.codewire.os-scan-db-built": "2026-12-27T18:00:00Z",
                        }
                    }
                ],
                strict=True,
            )
            self.assertEqual(stale_scan.returncode, 1)
            self.assertEqual(json.loads(stale_scan.stdout)["reason"], "stale_os_scan")

    def test_fp_race_explicit_digest_and_descendant_lineage(self) -> None:
        """Cover both halves of the concurrent main-commit fp-* race (#8904):
        1. Explicit --digest bypasses a raced :fp-* tag completely.
        2. Pure-reuse accepts a newer main descendant with identical inputs,
           and fails closed on a descendant with changed inputs or a side branch
           with identical inputs.
        """
        with tempfile.TemporaryDirectory(prefix="cw-reuse-race-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            _, head_sha, _ = _init_git_repo(repo)

            # Unrelated change on main: descendant of head_sha with identical cw-egress inputs.
            (repo / "README.md").write_text("docs only\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "docs-only descendant")
            descendant_same_sha = _git(repo, "rev-parse", "HEAD")

            # Input-changing commit on main: descendant of head_sha with different cw-egress inputs.
            (repo / "src/app.txt").write_text("v3\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "changed inputs descendant")
            descendant_changed_sha = _git(repo, "rev-parse", "HEAD")

            # Side branch from head_sha's parent with identical src/app.txt ("v2\n"):
            # neither ancestor nor descendant of head_sha.
            _git(repo, "checkout", "-q", "-b", "side-identical", "HEAD~3")
            (repo / "src/app.txt").write_text("v2\n", encoding="utf-8")
            (repo / "OTHER.txt").write_text("side\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "side identical")
            side_same_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-q", "main")

            head_fp = subprocess.run(
                [
                    sys.executable,
                    str(FP_SCRIPT),
                    "compute",
                    "--repo",
                    str(repo),
                    "--commit",
                    head_sha,
                    "--component",
                    "cw-egress",
                    "--raw",
                ],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

            built_digest = "sha256:" + "3" * 64
            raced_digest = "sha256:" + "4" * 64
            os_scan_ok = [
                {
                    "optional": {
                        "dev.codewire.image-family": "egress",
                        "dev.codewire.os-scan": "pass",
                        "dev.codewire.os-scan-scanner": EXPECTED_SCANNER,
                        "dev.codewire.os-scan-db-built": "2026-12-28T01:00:00Z",
                    }
                }
            ]

            # 1. Explicit --digest succeeds even when :fp-* tag resolution would fail.
            explicit = self._run_check(
                tmp,
                repo=repo,
                family="cw-egress",
                head_sha=head_sha,
                fingerprint=head_fp,
                digest_override=built_digest,
                tag_stdout=None,
                tag_rc=3,
                main_sig_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "egress",
                            "dev.codewire.verified": "main-ci",
                            "dev.codewire.source-sha": head_sha,
                        }
                    }
                ],
                os_scan_entries=os_scan_ok,
                strict=True,
            )
            self.assertEqual(explicit.returncode, 0, explicit.stderr)
            explicit_out = json.loads(explicit.stdout)
            self.assertTrue(explicit_out["reusable"])
            self.assertEqual(explicit_out["digest"], built_digest)
            self.assertEqual(explicit_out["builtFromSha"], head_sha)

            # 2a. Pure reuse: newer main descendant with identical inputs succeeds.
            desc_ok = self._run_check(
                tmp,
                repo=repo,
                family="cw-egress",
                head_sha=head_sha,
                fingerprint=head_fp,
                tag_stdout=raced_digest,
                main_sig_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "egress",
                            "dev.codewire.verified": "main-ci",
                            "dev.codewire.source-sha": descendant_same_sha,
                        }
                    }
                ],
                os_scan_entries=os_scan_ok,
                strict=True,
            )
            self.assertEqual(desc_ok.returncode, 0, desc_ok.stderr)
            desc_out = json.loads(desc_ok.stdout)
            self.assertTrue(desc_out["reusable"])
            self.assertEqual(desc_out["digest"], raced_digest)
            self.assertEqual(desc_out["builtFromSha"], descendant_same_sha)

            # 2b. Fail closed: newer main descendant whose inputs changed.
            desc_bad = self._run_check(
                tmp,
                repo=repo,
                family="cw-egress",
                head_sha=head_sha,
                fingerprint=head_fp,
                tag_stdout=raced_digest,
                main_sig_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "egress",
                            "dev.codewire.verified": "main-ci",
                            "dev.codewire.source-sha": descendant_changed_sha,
                        }
                    }
                ],
                os_scan_entries=os_scan_ok,
                strict=True,
            )
            self.assertEqual(desc_bad.returncode, 1)
            self.assertEqual(json.loads(desc_bad.stdout)["reason"], "fingerprint_mismatch")

            # 2c. Fail closed: side-branch commit even with identical inputs.
            side_bad = self._run_check(
                tmp,
                repo=repo,
                family="cw-egress",
                head_sha=head_sha,
                fingerprint=head_fp,
                tag_stdout=raced_digest,
                main_sig_entries=[
                    {
                        "optional": {
                            "dev.codewire.image-family": "egress",
                            "dev.codewire.verified": "main-ci",
                            "dev.codewire.source-sha": side_same_sha,
                        }
                    }
                ],
                os_scan_entries=os_scan_ok,
                strict=True,
            )
            self.assertEqual(side_bad.returncode, 1)
            self.assertEqual(json.loads(side_bad.stdout)["reason"], "not_ancestor")


class DeployDevHashSkipTests(unittest.TestCase):
    """Hermetic tests for cross-family fp-<hash> reuse, invalidation, GHCR/OS-scan skips."""

    def _init_multi_family_repo(self, repo: Path) -> dict[str, str]:
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "config", "user.name", "Test")
        _git(repo, "config", "user.email", "test@example.invalid")

        files = {
            "Cargo.lock": "version = 3\n",
            "scripts/runtime/dev/core-lifecycle-journey.sh": "#!/usr/bin/env bash\necho v1\n",
            "deployments/docker/services.Dockerfile": "FROM scratch\n",
            "deployments/docker/daemon.Dockerfile": "FROM scratch\n",
            "deployments/docker/dashboard.Dockerfile": "FROM scratch\n",
            "deployments/docker/derp.Dockerfile": "FROM scratch\n",
            "deployments/docker/mesh.Dockerfile": "FROM scratch\n",
            "deployments/docker/egress.Dockerfile": "FROM scratch\n",
            "deployments/docker/kvm-device-plugin.Dockerfile": "FROM scratch\n",
            "deployments/docker/metal-worker.Dockerfile": "FROM scratch\n",
            "deployments/docker/trustee-custody.Dockerfile": "FROM scratch\n",
            "images/pod-runtime/Dockerfile": "FROM scratch\n",
            "images/workspace-disk/Dockerfile": "FROM scratch\n",
            "images/workspace/Dockerfile": "FROM scratch\n",
            "crates/codewire-services/src/lib.rs": "pub fn s() {}\n",
            "crates/codewire-daemon/src/lib.rs": "pub fn d() {}\n",
            "crates/codewire-metal-worker/src/lib.rs": "pub fn m() {}\n",
            "crates/codewire-egress-node/src/lib.rs": "pub fn e() {}\n",
            "crates/codewire-kvm-device-plugin/src/lib.rs": "pub fn k() {}\n",
            "crates/codewire-trustee-custody/src/lib.rs": "pub fn t() {}\n",
        }
        for rel, content in files.items():
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        graph = {
            "schema": "codewire.ci-artifact-graph/v1",
            "policy_files": [],
            "non_artifact_inputs": [],
            "artifacts": {
                "dashboard_image": {
                    "kind": "file-set",
                    "inputs": ["Cargo.lock", "deployments/docker/dashboard.Dockerfile"],
                },
                "derp_image": {
                    "kind": "file-set",
                    "inputs": ["deployments/docker/derp.Dockerfile"],
                },
                "daemon_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.lock",
                        "deployments/docker/daemon.Dockerfile",
                        "crates/codewire-daemon/**",
                    ],
                },
                "services_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.lock",
                        "deployments/docker/services.Dockerfile",
                        "crates/codewire-services/**",
                    ],
                },
                "mesh_image": {
                    "kind": "file-set",
                    "inputs": ["Cargo.lock", "deployments/docker/mesh.Dockerfile"],
                },
                "pod_runtime_image": {
                    "kind": "file-set",
                    "inputs": ["Cargo.lock", "images/pod-runtime/Dockerfile"],
                },
                "metal_worker_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.lock",
                        "deployments/docker/metal-worker.Dockerfile",
                        "crates/codewire-metal-worker/**",
                    ],
                },
                "egress_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.lock",
                        "deployments/docker/egress.Dockerfile",
                        "crates/codewire-egress-node/**",
                    ],
                },
                "kvm_device_plugin_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.lock",
                        "deployments/docker/kvm-device-plugin.Dockerfile",
                        "crates/codewire-kvm-device-plugin/**",
                    ],
                },
                "trustee_custody_image": {
                    "kind": "file-set",
                    "inputs": [
                        "Cargo.lock",
                        "deployments/docker/trustee-custody.Dockerfile",
                        "crates/codewire-trustee-custody/**",
                    ],
                },
                "workspace_image": {
                    "kind": "file-set",
                    "inputs": ["images/workspace/Dockerfile"],
                },
                "workspace_disk_image": {
                    "kind": "file-set",
                    "inputs": ["images/workspace-disk/Dockerfile"],
                },
            },
        }
        graph_path = repo / "scripts/ci/plan/artifact-graph.json"
        graph_path.parent.mkdir(parents=True, exist_ok=True)
        graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")

        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "base")
        base_sha = _git(repo, "rev-parse", "HEAD")

        # Script-only change (like #8999 touching only scripts/runtime/)
        (repo / "scripts/runtime/dev/core-lifecycle-journey.sh").write_text(
            "#!/usr/bin/env bash\necho v2\n", encoding="utf-8"
        )
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "script-only change")
        script_only_sha = _git(repo, "rev-parse", "HEAD")

        # Dockerfile-only change for daemon
        (repo / "deployments/docker/daemon.Dockerfile").write_text(
            "FROM scratch\nLABEL v=2\n", encoding="utf-8"
        )
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "daemon dockerfile change")
        daemon_df_sha = _git(repo, "rev-parse", "HEAD")

        # Crate-only change for metal-worker
        (repo / "crates/codewire-metal-worker/src/lib.rs").write_text(
            "pub fn m() { let _ = 1; }\n", encoding="utf-8"
        )
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "metal-worker crate change")
        metal_crate_sha = _git(repo, "rev-parse", "HEAD")

        # Cargo.lock change invalidating all Rust-backed image families
        (repo / "Cargo.lock").write_text("version = 3\n# bumped\n", encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "cargo lock change")
        cargo_lock_sha = _git(repo, "rev-parse", "HEAD")

        return {
            "base": base_sha,
            "script_only": script_only_sha,
            "daemon_df": daemon_df_sha,
            "metal_crate": metal_crate_sha,
            "cargo_lock": cargo_lock_sha,
        }

    def _compute_all_fps(self, repo: Path, commit: str) -> dict[str, str]:
        proc = subprocess.run(
            [
                sys.executable,
                str(FP_SCRIPT),
                "compute",
                "--repo",
                str(repo),
                "--commit",
                commit,
                "--include-optional",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(proc.stdout)

    def test_script_only_reuses_all_and_input_changes_invalidate_exact_families(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cw-hash-skip-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            shas = self._init_multi_family_repo(repo)

            base_fps = self._compute_all_fps(repo, shas["base"])
            script_fps = self._compute_all_fps(repo, shas["script_only"])
            daemon_df_fps = self._compute_all_fps(repo, shas["daemon_df"])
            metal_crate_fps = self._compute_all_fps(repo, shas["metal_crate"])
            cargo_lock_fps = self._compute_all_fps(repo, shas["cargo_lock"])

            # (a) Script-only change preserves every single image family hash.
            self.assertEqual(base_fps, script_fps)

            # (b1) Changing daemon.Dockerfile invalidates ONLY daemon.
            self.assertNotEqual(daemon_df_fps["daemon"], script_fps["daemon"])
            for unchanged in (
                "dashboard",
                "derp",
                "services",
                "mesh",
                "pod-runtime",
                "cw-metal-worker",
                "cw-egress",
                "kvm-device-plugin",
                "trustee-custody",
                "workspace-disk",
            ):
                self.assertEqual(daemon_df_fps[unchanged], script_fps[unchanged], unchanged)

            # (b2) Changing codewire-metal-worker crate invalidates ONLY cw-metal-worker.
            self.assertNotEqual(metal_crate_fps["cw-metal-worker"], daemon_df_fps["cw-metal-worker"])
            for unchanged in (
                "dashboard",
                "derp",
                "daemon",
                "services",
                "mesh",
                "pod-runtime",
                "cw-egress",
                "kvm-device-plugin",
                "trustee-custody",
                "workspace-disk",
            ):
                self.assertEqual(metal_crate_fps[unchanged], daemon_df_fps[unchanged], unchanged)

            # (b3) Changing Cargo.lock invalidates every Rust-backed family while leaving derp/workspace-disk unchanged.
            for affected in (
                "dashboard",
                "daemon",
                "services",
                "mesh",
                "pod-runtime",
                "cw-metal-worker",
                "cw-egress",
                "kvm-device-plugin",
                "trustee-custody",
            ):
                self.assertNotEqual(cargo_lock_fps[affected], metal_crate_fps[affected], affected)
            self.assertEqual(cargo_lock_fps["derp"], metal_crate_fps["derp"])
            self.assertEqual(cargo_lock_fps["workspace-disk"], metal_crate_fps["workspace-disk"])

            # Verify check-fp-reuse.sh and verify-fp-reuse.py reuse all families on script_only
            # and fail closed on invalidated or unverified families.
            pub = tmp / "runtime.pub"
            pub.write_text("dummy-public-key\n", encoding="utf-8")

            published_tags: dict[str, str] = {}
            cosign_family_map = {
                "dashboard": ("codewire/dashboard", "dashboard"),
                "derp": ("codewire/derp", "derp"),
                "daemon": ("codewire/daemon", "daemon"),
                "services": ("codewire/services", "services"),
                "mesh": ("codewire/mesh", "mesh"),
                "pod-runtime": ("codewire/pod-runtime", "pod-runtime"),
                "cw-metal-worker": ("codewire/metal-worker", "metal-worker"),
                "cw-egress": ("codewire/egress", "egress"),
                "kvm-device-plugin": ("codewire/kvm-device-plugin", "kvm-device-plugin"),
                "trustee-custody": ("codewire/trustee-custody", "trustee-custody"),
                "workspace-disk": ("codewire/workspace-disk", "workspace-disk"),
            }
            for idx, (comp, (repo_path, _)) in enumerate(cosign_family_map.items()):
                digest = f"sha256:{idx:064x}"
                published_tags[f"{REGISTRY}/{repo_path}:fp-{base_fps[comp]}"] = digest

            tags_file = tmp / "tags.json"
            tags_file.write_text(json.dumps(published_tags), encoding="utf-8")

            resolver = tmp / "resolver.py"
            _write_executable(
                resolver,
                f"""#!/usr/bin/env python3
import json, sys
tags = json.loads(open({str(tags_file)!r}).read())
ref = f"{{sys.argv[1]}}:{{sys.argv[2]}}"
if ref in tags:
    print(tags[ref])
    sys.exit(0)
print("manifest unknown", file=sys.stderr)
sys.exit(3)
""",
            )
            fake_cosign = tmp / "cosign.py"
            _write_executable(
                fake_cosign,
                f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
annotations = {{}}
for i, a in enumerate(args):
    if a == "--annotations" and i + 1 < len(args):
        k, v = args[i + 1].split("=", 1)
        annotations[k] = v
fam = annotations.get("dev.codewire.image-family", "")
if annotations.get("dev.codewire.os-scan") == "pass":
    print(json.dumps([{{
        "optional": {{
            "dev.codewire.image-family": fam,
            "dev.codewire.os-scan": "pass",
            "dev.codewire.os-scan-scanner": {EXPECTED_SCANNER!r},
            "dev.codewire.os-scan-db-built": "2026-12-28T10:00:00Z",
        }}
    }}]))
    sys.exit(0)
if annotations.get("dev.codewire.verified") == "main-ci":
    print(json.dumps([{{
        "optional": {{
            "dev.codewire.image-family": fam,
            "dev.codewire.verified": "main-ci",
            "dev.codewire.source-sha": {shas["script_only"]!r},
            "dev.codewire.built-from-sha": {shas["base"]!r},
        }}
    }}]))
    sys.exit(0)
sys.exit(1)
""",
            )
            env = os.environ.copy()
            env["CODEWIRE_COSIGN_BIN"] = str(fake_cosign)
            env["CODEWIRE_FP_TAG_RESOLVER"] = str(resolver)

            for comp in cosign_family_map:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(REUSE_SCRIPT),
                        "check",
                        "--family",
                        comp,
                        "--fingerprint",
                        script_fps[comp],
                        "--head-sha",
                        shas["script_only"],
                        "--public-key",
                        str(pub),
                        "--registry",
                        REGISTRY,
                        "--repo",
                        str(repo),
                        "--strict",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{comp}: {proc.stdout}\n{proc.stderr}")
                out = json.loads(proc.stdout)
                self.assertTrue(out["reusable"], comp)
                # built-from-sha is preferred over source-sha so OCI/SLSA provenance matches.
                self.assertEqual(out["builtFromSha"], shas["base"], comp)

            # Invalidated daemon Dockerfile fingerprint must fail closed with missing_tag.
            daemon_miss = subprocess.run(
                [
                    sys.executable,
                    str(REUSE_SCRIPT),
                    "check",
                    "--family",
                    "daemon",
                    "--fingerprint",
                    daemon_df_fps["daemon"],
                    "--head-sha",
                    shas["daemon_df"],
                    "--public-key",
                    str(pub),
                    "--registry",
                    REGISTRY,
                    "--repo",
                    str(repo),
                    "--strict",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(daemon_miss.returncode, 1)
            self.assertEqual(json.loads(daemon_miss.stdout)["reason"], "missing_tag")

    def test_check_os_scan_reuse_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cw-os-scan-reuse-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            pub = tmp / "runtime.pub"
            pub.write_text("dummy-public-key\n", encoding="utf-8")
            ref = f"{REGISTRY}/codewire/services@sha256:{'a' * 64}"

            def run_os_scan_check(cosign_body: str, *, now: str = "2026-12-28T15:00:00Z") -> subprocess.CompletedProcess[str]:
                fake_cosign = tmp / "cosign.py"
                _write_executable(fake_cosign, cosign_body)
                env = os.environ.copy()
                env["CODEWIRE_COSIGN_BIN"] = str(fake_cosign)
                return subprocess.run(
                    [
                        sys.executable,
                        str(REUSE_SCRIPT),
                        "check-os-scan",
                        "--family",
                        "services",
                        "--ref",
                        ref,
                        "--public-key",
                        str(pub),
                        "--max-db-age-hours",
                        "120",
                        "--now",
                        now,
                        "--strict",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )

            # Fresh valid signature -> reusable=True.
            ok = run_os_scan_check(
                f"""#!/usr/bin/env python3
import json
print(json.dumps([{{"optional": {{"dev.codewire.image-family": "services", "dev.codewire.os-scan": "pass", "dev.codewire.os-scan-scanner": {EXPECTED_SCANNER!r}, "dev.codewire.os-scan-db-built": "2026-12-28T10:00:00Z"}}}}]))
"""
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertTrue(json.loads(ok.stdout)["reusable"])

            # Expired db-built (>120h old) -> fail closed.
            expired = run_os_scan_check(
                f"""#!/usr/bin/env python3
import json
print(json.dumps([{{"optional": {{"dev.codewire.image-family": "services", "dev.codewire.os-scan": "pass", "dev.codewire.os-scan-scanner": {EXPECTED_SCANNER!r}, "dev.codewire.os-scan-db-built": "2026-12-20T00:00:00Z"}}}}]))
"""
            )
            self.assertEqual(expired.returncode, 1)
            self.assertEqual(json.loads(expired.stdout)["reason"], "expired_os_scan_db")

            # Stale scanner revision -> fail closed.
            stale = run_os_scan_check(
                f"""#!/usr/bin/env python3
import json
print(json.dumps([{{"optional": {{"dev.codewire.image-family": "services", "dev.codewire.os-scan": "pass", "dev.codewire.os-scan-scanner": "{'f' * 40}", "dev.codewire.os-scan-db-built": "2026-12-28T10:00:00Z"}}}}]))
"""
            )
            self.assertEqual(stale.returncode, 1)
            self.assertEqual(json.loads(stale.stdout)["reason"], "stale_os_scan")

            # Missing signature -> fail closed.
            missing = run_os_scan_check("#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n")
            self.assertEqual(missing.returncode, 1)
            self.assertFalse(json.loads(missing.stdout)["reusable"])

    def test_check_ghcr_mirror_reuse_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cw-ghcr-reuse-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            pub = tmp / "runtime.pub"
            pub.write_text("dummy-public-key\n", encoding="utf-8")
            built_sha = "1" * 40
            families = ("dashboard", "derp", "daemon", "services", "mesh")
            digests = {fam: f"sha256:{idx + 1:064x}" for idx, fam in enumerate(families)}
            bundle = {
                "schema": "codewire.image-bundle/v1",
                "source": {"sha": "2" * 40},
                "images": [
                    {"family": fam, "ref": f"{REGISTRY}/codewire/{fam}@{digests[fam]}"}
                    for fam in families
                ],
            }
            bundle_path = tmp / "bundle.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

            def run_ghcr_check(missing_digest_fam: str | None = None, missing_sig_fam: str | None = None) -> subprocess.CompletedProcess[str]:
                fake_skopeo = tmp / "skopeo.py"
                _write_executable(
                    fake_skopeo,
                    f"""#!/usr/bin/env python3
import sys
ref = sys.argv[-1]
missing = {missing_digest_fam!r}
if missing and f"/{{missing}}@" in ref:
    print("manifest unknown", file=sys.stderr)
    sys.exit(1)
print(ref.rsplit("@", 1)[1])
""",
                )
                fake_cosign = tmp / "cosign.py"
                _write_executable(
                    fake_cosign,
                    f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
annotations = {{}}
for i, a in enumerate(args):
    if a == "--annotations" and i + 1 < len(args):
        k, v = args[i + 1].split("=", 1)
        annotations[k] = v
fam = annotations.get("dev.codewire.image-family")
if fam == {missing_sig_fam!r}:
    print("no matching signatures", file=sys.stderr)
    sys.exit(1)
if annotations.get("dev.codewire.verified") == "main-ci" and annotations.get("dev.codewire.built-from-sha") == {built_sha!r}:
    print(json.dumps([{{"optional": annotations}}]))
    sys.exit(0)
sys.exit(1)
""",
                )
                env = os.environ.copy()
                env["SKOPEO_RUNNER"] = str(fake_skopeo)
                env["CODEWIRE_COSIGN_BIN"] = str(fake_cosign)
                cmd = [
                    sys.executable,
                    str(REUSE_SCRIPT),
                    "check-ghcr-mirror",
                    "--bundle",
                    str(bundle_path),
                    "--public-key",
                    str(pub),
                    "--strict",
                ]
                for fam in families:
                    cmd += ["--built-from", f"{fam}={built_sha}"]
                return subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)

            ok = run_ghcr_check()
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertTrue(json.loads(ok.stdout)["reusable"])

            miss_digest = run_ghcr_check(missing_digest_fam="daemon")
            self.assertEqual(miss_digest.returncode, 1)
            self.assertEqual(json.loads(miss_digest.stdout)["reason"], "ghcr_digest_absent")

            miss_sig = run_ghcr_check(missing_sig_fam="mesh")
            self.assertEqual(miss_sig.returncode, 1)
            self.assertEqual(json.loads(miss_sig.stdout)["reason"], "ghcr_signature_absent")

    def test_check_fp_reuse_shell_wrapper(self) -> None:
        wrapper = ROOT / "scripts/ci/images/check-fp-reuse.sh"
        with tempfile.TemporaryDirectory(prefix="cw-check-fp-sh-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            base_sha, head_sha, _ = _init_git_repo(repo)
            fp = "a" * 64
            digest = f"sha256:{'b' * 64}"
            pub = tmp / "runtime.pub"
            pub.write_text("dummy-public-key\n", encoding="utf-8")

            fake_fetcher = tmp / "fetch.sh"
            _write_executable(
                fake_fetcher,
                """#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == "--pull" ]] || exit 1
printf 'robot$pull\\n' >"$2"
printf 'secret\\n' >"$3"
""",
            )
            fake_docker = tmp / "docker.sh"
            _write_executable(
                fake_docker,
                f"""#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == "login" ]]; then
  cat >/dev/null
  exit 0
fi
if [[ "$1" == "buildx" && "$2" == "imagetools" && "$3" == "inspect" ]]; then
  if [[ "${{FAKE_MISSING_TAG:-0}}" == "1" ]]; then
    echo "manifest unknown" >&2
    exit 1
  fi
  printf '{{"digest":"%s"}}\\n' "{digest}"
  exit 0
fi
exit 1
""",
            )
            fake_cosign = tmp / "cosign.py"
            _write_executable(
                fake_cosign,
                f"""#!/usr/bin/env python3
import json, os, sys
if os.environ.get("FAKE_BAD_COSIGN") == "1":
    sys.exit(1)
args = sys.argv[1:]
annotations = {{}}
for i, a in enumerate(args):
    if a == "--annotations" and i + 1 < len(args):
        k, v = args[i + 1].split("=", 1)
        annotations[k] = v
fam = annotations.get("dev.codewire.image-family", "")
if annotations.get("dev.codewire.os-scan") == "pass":
    print(json.dumps([{{
        "optional": {{
            "dev.codewire.image-family": fam,
            "dev.codewire.os-scan": "pass",
            "dev.codewire.os-scan-scanner": {EXPECTED_SCANNER!r},
            "dev.codewire.os-scan-db-built": "2026-12-28T10:00:00Z",
        }}
    }}]))
    sys.exit(0)
print(json.dumps([{{
    "optional": {{
        "dev.codewire.image-family": fam,
        "dev.codewire.verified": "main-ci",
        "dev.codewire.source-sha": {base_sha!r},
    }}
}}]))
""",
            )

            # Copy check-fp-reuse.sh and verify-fp-reuse.py into synthetic repo so ROOT=repo.
            (repo / "scripts/ci/images").mkdir(parents=True, exist_ok=True)
            (repo / "scripts/ci/images/check-fp-reuse.sh").write_text(
                wrapper.read_text(encoding="utf-8"), encoding="utf-8"
            )
            (repo / "scripts/ci/images/check-fp-reuse.sh").chmod(stat.S_IRWXU)
            (repo / "scripts/ci/images/verify-fp-reuse.py").write_text(
                REUSE_SCRIPT.read_text(encoding="utf-8"), encoding="utf-8"
            )
            (repo / "scripts/ci/images/verify-fp-reuse.py").chmod(stat.S_IRWXU)

            base_env = os.environ.copy()
            base_env.update(
                {
                    "CODEWIRE_IMAGE_REGISTRY": REGISTRY,
                    "GITHUB_SHA": head_sha,
                    "CODEWIRE_RUNTIME_SIGNING_PUB": str(pub),
                    "OPENBAO_HARBOR_CREDENTIAL_FETCHER": str(fake_fetcher),
                    "DOCKER_BIN": str(fake_docker),
                    "CODEWIRE_COSIGN_BIN": str(fake_cosign),
                    "RUNNER_TEMP": str(tmp),
                }
            )

            present = subprocess.run(
                [str(repo / "scripts/ci/images/check-fp-reuse.sh"), "metal-worker", fp],
                capture_output=True,
                text=True,
                env=base_env,
                check=False,
            )
            self.assertEqual(present.returncode, 0, f"stdout={present.stdout!r} stderr={present.stderr!r}")
            self.assertEqual(present.stdout.strip(), "present")

            # Missing tag fails closed to absent.
            miss_env = base_env.copy()
            miss_env["FAKE_MISSING_TAG"] = "1"
            absent_tag = subprocess.run(
                [str(repo / "scripts/ci/images/check-fp-reuse.sh"), "metal-worker", fp],
                capture_output=True,
                text=True,
                env=miss_env,
                check=True,
            )
            self.assertEqual(absent_tag.stdout.strip(), "absent")

            # Unverified signature fails closed to absent.
            sig_env = base_env.copy()
            sig_env["FAKE_BAD_COSIGN"] = "1"
            absent_sig = subprocess.run(
                [str(repo / "scripts/ci/images/check-fp-reuse.sh"), "metal-worker", fp],
                capture_output=True,
                text=True,
                env=sig_env,
                check=True,
            )
            self.assertEqual(absent_sig.stdout.strip(), "absent")


if __name__ == "__main__":
    unittest.main()
