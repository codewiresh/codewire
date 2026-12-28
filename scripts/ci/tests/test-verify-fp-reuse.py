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


if __name__ == "__main__":
    unittest.main()
