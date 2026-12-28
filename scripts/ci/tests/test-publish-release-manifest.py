#!/usr/bin/env python3
"""Unit tests for publish-release-manifest.py (#8904).

Uses an in-process synthetic OCI Distribution v2 HTTP server and fake Cosign /
signer executables — zero live registry or OpenBao calls.
"""

from __future__ import annotations

import copy
import hashlib
import http.server
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
TMP_BASE = ROOT / ".tmp"
TMP_BASE.mkdir(parents=True, exist_ok=True)
MANIFEST_SCRIPT = ROOT / "scripts/ci/images/publish-release-manifest.py"
FP_SCRIPT = ROOT / "scripts/ci/images/component-fingerprint.py"
EXPECTED_SCANNER = "47a53e3035dbbd040f3249bd2ac858617a7c8fd7"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> tuple[str, str, str, dict[str, str]]:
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
    head_tree = _git(repo, "rev-parse", f"{head_sha}^{{tree}}")

    fps = json.loads(
        subprocess.run(
            [sys.executable, str(FP_SCRIPT), "compute", "--repo", str(repo), "--commit", head_sha],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    return base_sha, head_sha, head_tree, fps


def _sample_components(
    registry: str,
    built_from: str,
    fingerprints: dict[str, str],
    *,
    scanner: str = EXPECTED_SCANNER,
) -> dict[str, dict]:
    repo_map = {
        "dashboard": "codewire/dashboard",
        "derp": "codewire/derp",
        "daemon": "codewire/daemon",
        "services": "codewire/services",
        "mesh": "codewire/mesh",
        "pod-runtime": "codewire/pod-runtime",
        "cw-metal-worker": "codewire/metal-worker",
        "cw-egress": "codewire/egress",
        "kvm-device-plugin": "codewire/kvm-device-plugin",
        "workspace": "codewire/workspace",
        "workspace-disk": "codewire/workspace-disk",
    }
    components: dict[str, dict] = {}
    for idx, (name, repo_path) in enumerate(repo_map.items(), start=1):
        digest = f"sha256:{idx:064x}"
        entry: dict = {
            "repository": f"{registry}/{repo_path}",
            "digest": digest,
            "inputFingerprint": fingerprints[name],
            "builtFromSha": built_from,
            "osScan": (
                {"status": "not-applicable", "scanner": "none", "dbBuilt": None}
                if name == "workspace-disk"
                else {
                    "status": "pass",
                    "scanner": scanner,
                    "dbBuilt": "2026-12-27T18:00:00Z",
                }
            ),
        }
        if name == "workspace-disk":
            ws_digest = f"sha256:{10:064x}"
            entry["diskMetadata"] = {
                "workspaceImage": f"{registry}/codewire/workspace@{ws_digest}",
                "verityRootHash": "a" * 64,
                "veritySalt": "b" * 32,
                "dmVerityRootHash": "c" * 64,
                "dmVerityDataBlocks": 2296821,
            }
        components[name] = entry
    return components


class FakeOciRegistry:
    """In-process synthetic OCI Distribution v2 registry."""

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.manifests: dict[str, bytes] = {}
        self.uploads: dict[str, bytearray] = {}
        self.tamper_manifest_header = False
        self.tamper_blob_bytes = False
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.host = f"127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def _handler(self):
        registry = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_HEAD(self) -> None:
                if "/blobs/" in self.path:
                    digest = self.path.rsplit("/blobs/", 1)[1]
                    if digest in registry.blobs:
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(registry.blobs[digest])))
                        self.end_headers()
                        return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                if self.path.endswith("/blobs/uploads/"):
                    upload_id = str(len(registry.uploads) + 1)
                    registry.uploads[upload_id] = bytearray()
                    self.send_response(202)
                    self.send_header("Location", f"{self.path}{upload_id}")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_PUT(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                if "/blobs/uploads/" in self.path:
                    digest = self.path.split("digest=", 1)[1]
                    registry.blobs[digest] = body
                    self.send_response(201)
                    self.send_header("Docker-Content-Digest", digest)
                    self.end_headers()
                    return
                if "/manifests/" in self.path:
                    ref = self.path.rsplit("/manifests/", 1)[1]
                    digest = "sha256:" + hashlib.sha256(body).hexdigest()
                    registry.manifests[ref] = body
                    registry.manifests[digest] = body
                    self.send_response(201)
                    self.send_header("Docker-Content-Digest", digest)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_GET(self) -> None:
                if "/manifests/" in self.path:
                    ref = self.path.rsplit("/manifests/", 1)[1]
                    if ref not in registry.manifests:
                        self.send_response(404)
                        self.end_headers()
                        return
                    body = registry.manifests[ref]
                    digest = "sha256:" + hashlib.sha256(body).hexdigest()
                    if registry.tamper_manifest_header:
                        digest = "sha256:" + "f" * 64
                    self.send_response(200)
                    self.send_header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
                    self.send_header("Docker-Content-Digest", digest)
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if "/blobs/" in self.path:
                    digest = self.path.rsplit("/blobs/", 1)[1]
                    if digest not in registry.blobs:
                        self.send_response(404)
                        self.end_headers()
                        return
                    body = registry.blobs[digest]
                    if registry.tamper_blob_bytes and len(body) > 4:
                        body = b" " + body[1:]
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        return Handler


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(stat.S_IRWXU)


class ReleaseManifestTests(unittest.TestCase):
    def test_schema_validation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cw-manifest-schema-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            _, head_sha, head_tree, fps = _init_git_repo(repo)
            registry = "registry.example.invalid"
            comp_file = tmp / "components.json"
            comp_file.write_text(
                json.dumps(_sample_components(registry, head_sha, fps)), encoding="utf-8"
            )
            manifest_file = tmp / "manifest.json"
            gen = subprocess.run(
                [
                    sys.executable,
                    str(MANIFEST_SCRIPT),
                    "generate",
                    "--source-sha",
                    head_sha,
                    "--source-tree",
                    head_tree,
                    "--main-ci-run",
                    "140912",
                    "--registry",
                    registry,
                    "--components-json",
                    str(comp_file),
                    "--output",
                    str(manifest_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)

            # Valid manifest passes validation including repo fingerprint recomputation.
            val = subprocess.run(
                [
                    sys.executable,
                    str(MANIFEST_SCRIPT),
                    "validate",
                    "--manifest",
                    str(manifest_file),
                    "--expected-registry",
                    registry,
                    "--expected-source-sha",
                    head_sha,
                    "--expected-scanner",
                    EXPECTED_SCANNER,
                    "--repo",
                    str(repo),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(val.returncode, 0, val.stderr)

            base_doc = json.loads(manifest_file.read_text(encoding="utf-8"))

            # Reject unknown key, wrong schemaVersion, wrong workspaceImage digest, non-canonical order.
            mutations = [
                ("unknown key", lambda d: d.__setitem__("extra", 1)),
                ("schemaVersion=1", lambda d: d.__setitem__("schemaVersion", 1)),
                (
                    "mismatched workspaceImage",
                    lambda d: d["images"]["workspace-disk"]["diskMetadata"].__setitem__(
                        "workspaceImage", f"{registry}/codewire/workspace@sha256:{'9' * 64}"
                    ),
                ),
                (
                    "stale scanner",
                    lambda d: d["images"]["dashboard"]["osScan"].__setitem__("scanner", "0" * 40),
                ),
                (
                    "non-canonical images order",
                    lambda d: d.__setitem__(
                        "images", dict(reversed(list(d["images"].items())))
                    ),
                ),
                (
                    "missing required component",
                    lambda d: d["images"].pop("pod-runtime"),
                ),
            ]
            for label, mutate in mutations:
                mutated = copy.deepcopy(base_doc)
                mutate(mutated)
                bad_path = tmp / f"bad-{label.replace(' ', '_')}.json"
                bad_path.write_text(json.dumps(mutated), encoding="utf-8")
                res = subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "validate",
                        "--manifest",
                        str(bad_path),
                        "--expected-scanner",
                        EXPECTED_SCANNER,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"expected rejection for {label}")

            # Reject duplicate JSON keys.
            dup_path = tmp / "dup.json"
            dup_path.write_text('{"schemaVersion": 2, "schemaVersion": 2}', encoding="utf-8")
            dup = subprocess.run(
                [sys.executable, str(MANIFEST_SCRIPT), "validate", "--manifest", str(dup_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(dup.returncode, 0)
            self.assertIn("duplicate JSON key", dup.stderr)

    def test_workspace_not_applicable_os_scan_allowed_while_runtime_requires_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cw-manifest-ws-osscan-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            _, head_sha, head_tree, fps = _init_git_repo(repo)
            registry = "registry.example.invalid"

            comps = _sample_components(registry, head_sha, fps)
            comps["workspace"]["osScan"] = {
                "status": "not-applicable",
                "scanner": "none",
                "dbBuilt": None,
            }
            comp_file = tmp / "components.json"
            comp_file.write_text(json.dumps(comps), encoding="utf-8")
            manifest_file = tmp / "manifest.json"
            subprocess.run(
                [
                    sys.executable,
                    str(MANIFEST_SCRIPT),
                    "generate",
                    "--source-sha",
                    head_sha,
                    "--source-tree",
                    head_tree,
                    "--main-ci-run",
                    "888",
                    "--registry",
                    registry,
                    "--components-json",
                    str(comp_file),
                    "--output",
                    str(manifest_file),
                ],
                check=True,
            )

            ok = subprocess.run(
                [
                    sys.executable,
                    str(MANIFEST_SCRIPT),
                    "validate",
                    "--manifest",
                    str(manifest_file),
                    "--expected-registry",
                    registry,
                    "--expected-source-sha",
                    head_sha,
                    "--expected-scanner",
                    EXPECTED_SCANNER,
                    "--repo",
                    str(repo),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

            # Malformed workspace not-applicable (non-none scanner) must fail closed.
            doc = json.loads(manifest_file.read_text(encoding="utf-8"))
            bad_ws = copy.deepcopy(doc)
            bad_ws["images"]["workspace"]["osScan"]["scanner"] = EXPECTED_SCANNER
            bad_ws_file = tmp / "bad-ws.json"
            bad_ws_file.write_text(json.dumps(bad_ws), encoding="utf-8")
            bad_ws_res = subprocess.run(
                [sys.executable, str(MANIFEST_SCRIPT), "validate", "--manifest", str(bad_ws_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_ws_res.returncode, 0)

            # Runtime images must still strictly require status=pass.
            bad_rt = copy.deepcopy(doc)
            bad_rt["images"]["dashboard"]["osScan"] = {
                "status": "not-applicable",
                "scanner": "none",
                "dbBuilt": None,
            }
            bad_rt_file = tmp / "bad-rt.json"
            bad_rt_file.write_text(json.dumps(bad_rt), encoding="utf-8")
            bad_rt_res = subprocess.run(
                [sys.executable, str(MANIFEST_SCRIPT), "validate", "--manifest", str(bad_rt_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_rt_res.returncode, 0)

    def test_publish_and_verify_end_to_end_with_tamper_rejection(self) -> None:
        registry = FakeOciRegistry()
        registry.start()
        try:
            with tempfile.TemporaryDirectory(prefix="cw-manifest-e2e-", dir=TMP_BASE) as tmp_str:
                tmp = Path(tmp_str)
                repo = tmp / "repo"
                base_sha, head_sha, head_tree, fps = _init_git_repo(repo)
                pub_key = tmp / "runtime.pub"
                pub_key.write_text("-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n", encoding="utf-8")
                signer_log = tmp / "signer.log"
                fake_signer = tmp / "fake-signer.sh"
                _write_executable(
                    fake_signer,
                    "#!/usr/bin/env bash\n"
                    f"printf '%s|%s\\n' \"$*\" \"${{CODEWIRE_MAIN_CI_RUN:-}}\" >> '{signer_log}'\n",
                )

                comp_file = tmp / "components.json"
                comp_file.write_text(
                    json.dumps(_sample_components(registry.host, base_sha, fps)), encoding="utf-8"
                )
                manifest_file = tmp / "manifest.json"
                subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "generate",
                        "--source-sha",
                        head_sha,
                        "--source-tree",
                        head_tree,
                        "--main-ci-run",
                        "555",
                        "--registry",
                        registry.host,
                        "--components-json",
                        str(comp_file),
                        "--output",
                        str(manifest_file),
                    ],
                    check=True,
                )

                pub = subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "publish",
                        "--manifest",
                        str(manifest_file),
                        "--registry",
                        registry.host,
                        "--scheme",
                        "http",
                        "--public-key",
                        str(pub_key),
                        "--signer",
                        str(fake_signer),
                        "--repo",
                        str(repo),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(pub.returncode, 0, pub.stderr)
                pub_out = json.loads(pub.stdout)
                self.assertTrue(pub_out["manifestDigest"].startswith("sha256:"))
                self.assertIn(head_sha, registry.manifests)
                self.assertIn(pub_out["manifestDigest"], registry.manifests)
                self.assertIn("--release-manifest", signer_log.read_text(encoding="utf-8"))
                self.assertIn("|555", signer_log.read_text(encoding="utf-8"))

                # Fake Cosign verifier that accepts valid manifest + component annotations.
                fake_cosign = tmp / "fake-cosign.py"
                _write_executable(
                    fake_cosign,
                    f"#!{sys.executable}\n"
                    "import json, os, sys\n"
                    "args = sys.argv[1:]\n"
                    "if os.environ.get('FAIL_MANIFEST_SIG') == '1' and 'dev.codewire.image-family=release-manifest' in args:\n"
                    "    sys.stderr.write('invalid manifest signature\\n')\n"
                    "    sys.exit(1)\n"
                    "ann = {}\n"
                    "for i, a in enumerate(args):\n"
                    "    if a == '--annotations' and i + 1 < len(args):\n"
                    "        k, v = args[i + 1].split('=', 1)\n"
                    "        ann[k] = v\n"
                    "if ann.get('dev.codewire.image-family') == 'release-manifest':\n"
                    "    print(json.dumps([{'optional': ann}]))\n"
                    "    sys.exit(0)\n"
                    "if ann.get('dev.codewire.os-scan') == 'pass':\n"
                    f"    ann['dev.codewire.os-scan-scanner'] = os.environ.get('OVERRIDE_SCANNER', {EXPECTED_SCANNER!r})\n"
                    "    ann['dev.codewire.os-scan-db-built'] = '2026-12-27T18:00:00Z'\n"
                    "    print(json.dumps([{'optional': ann}]))\n"
                    "    sys.exit(0)\n"
                    f"ann['dev.codewire.source-sha'] = {base_sha!r}\n"
                    "print(json.dumps([{'optional': ann}]))\n",
                )

                env = os.environ.copy()
                env["CODEWIRE_COSIGN_BIN"] = str(fake_cosign)

                ver = subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "verify",
                        "--registry",
                        registry.host,
                        "--scheme",
                        "http",
                        "--reference",
                        head_sha,
                        "--expected-source-sha",
                        head_sha,
                        "--public-key",
                        str(pub_key),
                        "--repo",
                        str(repo),
                        "--require-os-scan",
                        "--verify-components",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(ver.returncode, 0, ver.stderr)
                ver_out = json.loads(ver.stdout)
                self.assertTrue(ver_out["verified"])
                self.assertEqual(ver_out["manifestDigest"], pub_out["manifestDigest"])

                # Fail closed on tampered manifest signature.
                bad_sig_env = env.copy()
                bad_sig_env["FAIL_MANIFEST_SIG"] = "1"
                bad_sig = subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "verify",
                        "--registry",
                        registry.host,
                        "--scheme",
                        "http",
                        "--reference",
                        head_sha,
                        "--public-key",
                        str(pub_key),
                    ],
                    capture_output=True,
                    text=True,
                    env=bad_sig_env,
                    check=False,
                )
                self.assertNotEqual(bad_sig.returncode, 0)

                # Fail closed on stale component OS-scan revision.
                stale_env = env.copy()
                stale_env["OVERRIDE_SCANNER"] = "9" * 40
                stale = subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "verify",
                        "--registry",
                        registry.host,
                        "--scheme",
                        "http",
                        "--reference",
                        head_sha,
                        "--public-key",
                        str(pub_key),
                        "--repo",
                        str(repo),
                        "--verify-components",
                    ],
                    capture_output=True,
                    text=True,
                    env=stale_env,
                    check=False,
                )
                self.assertNotEqual(stale.returncode, 0)
                self.assertIn("stale_os_scan", stale.stderr)

                # Fail closed on tampered OCI Docker-Content-Digest header.
                registry.tamper_manifest_header = True
                bad_hdr = subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "verify",
                        "--registry",
                        registry.host,
                        "--scheme",
                        "http",
                        "--reference",
                        head_sha,
                        "--public-key",
                        str(pub_key),
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                registry.tamper_manifest_header = False
                self.assertNotEqual(bad_hdr.returncode, 0)
                self.assertIn("Docker-Content-Digest", bad_hdr.stderr)

                # Fail closed on tampered layer blob bytes.
                registry.tamper_blob_bytes = True
                bad_blob = subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "verify",
                        "--registry",
                        registry.host,
                        "--scheme",
                        "http",
                        "--reference",
                        head_sha,
                        "--public-key",
                        str(pub_key),
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                registry.tamper_blob_bytes = False
                self.assertNotEqual(bad_blob.returncode, 0)
                self.assertIn("layer digest", bad_blob.stderr)
        finally:
            registry.stop()

    def test_verify_accepts_identical_fp_descendant_and_rejects_changed_descendant(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cw-manifest-desc-", dir=TMP_BASE) as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            _, head_sha, head_tree, fps = _init_git_repo(repo)

            # Docs-only descendant on main: identical component inputs.
            (repo / "README.md").write_text("unrelated\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "docs-only descendant")
            descendant_same_sha = _git(repo, "rev-parse", "HEAD")

            # Input-changing descendant on main.
            (repo / "src/app.txt").write_text("v3\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "changed inputs descendant")
            descendant_changed_sha = _git(repo, "rev-parse", "HEAD")

            registry = "registry.example.invalid"
            pub_key = tmp / "runtime.pub"
            pub_key.write_text("-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n", encoding="utf-8")

            def run_verify(egress_built_from: str) -> subprocess.CompletedProcess[str]:
                comps = _sample_components(registry, head_sha, fps)
                comps["cw-egress"]["builtFromSha"] = egress_built_from
                comp_file = tmp / f"components-{egress_built_from[:8]}.json"
                comp_file.write_text(json.dumps(comps), encoding="utf-8")
                manifest_file = tmp / f"manifest-{egress_built_from[:8]}.json"
                subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "generate",
                        "--source-sha",
                        head_sha,
                        "--source-tree",
                        head_tree,
                        "--main-ci-run",
                        "777",
                        "--registry",
                        registry,
                        "--components-json",
                        str(comp_file),
                        "--output",
                        str(manifest_file),
                    ],
                    check=True,
                )
                return subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "verify",
                        "--manifest-file",
                        str(manifest_file),
                        "--registry",
                        registry,
                        "--expected-source-sha",
                        head_sha,
                        "--public-key",
                        str(pub_key),
                        "--skip-manifest-signature",
                        "--repo",
                        str(repo),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            ok = run_verify(descendant_same_sha)
            self.assertEqual(ok.returncode, 0, ok.stderr)

            bad = run_verify(descendant_changed_sha)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("failed lineage check", bad.stderr)

    def test_disk_metadata_extraction_from_oci_index_and_manifest_fail_closed(self) -> None:
        registry = FakeOciRegistry()
        registry.start()
        try:
            root_hash = "a" * 64
            salt = "b" * 32
            data_blocks = "2296833"

            def put_blob(payload: bytes) -> tuple[str, int]:
                digest = "sha256:" + hashlib.sha256(payload).hexdigest()
                registry.blobs[digest] = payload
                return digest, len(payload)

            def put_manifest(doc: dict) -> tuple[str, int]:
                raw = json.dumps(doc, separators=(",", ":")).encode("utf-8")
                digest = "sha256:" + hashlib.sha256(raw).hexdigest()
                registry.manifests[digest] = raw
                return digest, len(raw)

            verity_kv = {
                "sh.codewire.workspace-disk.verity-root-hash": root_hash,
                "sh.codewire.workspace-disk.verity-salt": salt,
                "sh.codewire.workspace-disk.verity-data-blocks": data_blocks,
            }

            # 1. Realistic BuildKit OCI index (linux/amd64 + attestation-manifest) with
            #    both index annotations and image config labels, and a huge unstored layer.
            cfg_bytes = json.dumps(
                {
                    "architecture": "amd64",
                    "os": "linux",
                    "config": {"Labels": dict(verity_kv)},
                }
            ).encode("utf-8")
            cfg_digest, cfg_size = put_blob(cfg_bytes)
            child_manifest = {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": cfg_digest,
                    "size": cfg_size,
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
                        "digest": "sha256:" + "9" * 64,
                        "size": 7 * 1024 * 1024 * 1024,
                    }
                ],
                "annotations": dict(verity_kv),
            }
            child_digest, child_size = put_manifest(child_manifest)
            index_doc = {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": child_digest,
                        "size": child_size,
                        "platform": {"architecture": "amd64", "os": "linux"},
                    },
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": "sha256:" + "8" * 64,
                        "size": 800,
                        "annotations": {
                            "vnd.docker.reference.digest": child_digest,
                            "vnd.docker.reference.type": "attestation-manifest",
                        },
                        "platform": {"architecture": "unknown", "os": "unknown"},
                    },
                ],
                "annotations": dict(verity_kv),
            }
            index_digest, _ = put_manifest(index_doc)

            def run_disk_meta(digest: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "disk-metadata",
                        "--registry",
                        registry.host,
                        "--scheme",
                        "http",
                        "--digest",
                        digest,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            ok = run_disk_meta(index_digest)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(
                json.loads(ok.stdout),
                {
                    "verity_root_hash": root_hash,
                    "verity_salt": salt,
                    "verity_data_blocks": 2296833,
                },
            )

            # 2. Single-manifest image with config labels only (no annotations).
            single_manifest = {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": cfg_digest,
                    "size": cfg_size,
                },
                "layers": [],
            }
            single_digest, _ = put_manifest(single_manifest)
            ok_single = run_disk_meta(single_digest)
            self.assertEqual(ok_single.returncode, 0, ok_single.stderr)
            self.assertEqual(json.loads(ok_single.stdout)["verity_data_blocks"], 2296833)

            # 3. Mismatch between index annotations and config labels fails closed.
            mismatch_index = copy.deepcopy(index_doc)
            mismatch_index["annotations"]["sh.codewire.workspace-disk.verity-salt"] = "f" * 32
            mismatch_digest, _ = put_manifest(mismatch_index)
            bad_mismatch = run_disk_meta(mismatch_digest)
            self.assertNotEqual(bad_mismatch.returncode, 0)
            self.assertIn("mismatch", bad_mismatch.stderr)

            # 4. Missing verity metadata in both annotations and config labels fails closed.
            empty_cfg_digest, empty_cfg_size = put_blob(
                json.dumps({"config": {"Labels": {}}}).encode("utf-8")
            )
            missing_digest, _ = put_manifest(
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": {
                        "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": empty_cfg_digest,
                        "size": empty_cfg_size,
                    },
                    "layers": [],
                }
            )
            bad_missing = run_disk_meta(missing_digest)
            self.assertNotEqual(bad_missing.returncode, 0)
            self.assertIn("missing workspace-disk dm-verity metadata", bad_missing.stderr)

            # 5. Incomplete verity metadata fails closed.
            partial_cfg_digest, partial_cfg_size = put_blob(
                json.dumps(
                    {
                        "config": {
                            "Labels": {
                                "sh.codewire.workspace-disk.verity-root-hash": root_hash,
                            }
                        }
                    }
                ).encode("utf-8")
            )
            partial_digest, _ = put_manifest(
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": {
                        "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": partial_cfg_digest,
                        "size": partial_cfg_size,
                    },
                    "layers": [],
                }
            )
            bad_partial = run_disk_meta(partial_digest)
            self.assertNotEqual(bad_partial.returncode, 0)
            self.assertIn("incomplete workspace-disk verity metadata", bad_partial.stderr)

            # 6. Tampered config blob bytes fail digest verification.
            registry.tamper_blob_bytes = True
            bad_blob = run_disk_meta(index_digest)
            registry.tamper_blob_bytes = False
            self.assertNotEqual(bad_blob.returncode, 0)
            self.assertIn("digest", bad_blob.stderr)

            # 7. Tampered Docker-Content-Digest header fails closed.
            registry.tamper_manifest_header = True
            bad_hdr = run_disk_meta(index_digest)
            registry.tamper_manifest_header = False
            self.assertNotEqual(bad_hdr.returncode, 0)
            self.assertIn("Docker-Content-Digest", bad_hdr.stderr)

            # 8. Deriving image_disk_id from a paired multi-arch workspace OCI index
            #    matches codewire_vmm_guest_probe::image_disk::image_disk_id exactly.
            ws_amd64_hex = "d1da341f0684ac544607c89b576912de13177929dadc0404f28e0f9b047eb266"
            expected_image_disk_id = (
                "5864e6e36811ca9dce86f63dbce9a4a668be465eef9656b05ef0039d71b43d46"
            )
            ws_index_doc = {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": f"sha256:{ws_amd64_hex}",
                        "size": 11336,
                        "platform": {"architecture": "amd64", "os": "linux"},
                    },
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": "sha256:" + "5" * 64,
                        "size": 11336,
                        "platform": {"architecture": "arm64", "os": "linux"},
                    },
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": "sha256:" + "6" * 64,
                        "size": 839,
                        "annotations": {
                            "vnd.docker.reference.digest": f"sha256:{ws_amd64_hex}",
                            "vnd.docker.reference.type": "attestation-manifest",
                        },
                        "platform": {"architecture": "unknown", "os": "unknown"},
                    },
                ],
            }
            ws_index_digest, _ = put_manifest(ws_index_doc)

            def run_disk_meta_with_ws(digest: str, ws_digest: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "disk-metadata",
                        "--registry",
                        registry.host,
                        "--scheme",
                        "http",
                        "--digest",
                        digest,
                        "--workspace-digest",
                        ws_digest,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            ok_ws = run_disk_meta_with_ws(index_digest, ws_index_digest)
            self.assertEqual(ok_ws.returncode, 0, ok_ws.stderr)
            self.assertEqual(
                json.loads(ok_ws.stdout),
                {
                    "verity_root_hash": root_hash,
                    "verity_salt": salt,
                    "verity_data_blocks": 2296833,
                    "image_disk_id": expected_image_disk_id,
                },
            )

            # 9. Single-arch workspace manifest derives image_disk_id from its own digest.
            ws_single_digest, _ = put_manifest(
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": {
                        "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": cfg_digest,
                        "size": cfg_size,
                    },
                    "layers": [],
                }
            )
            ok_ws_single = run_disk_meta_with_ws(index_digest, ws_single_digest)
            self.assertEqual(ok_ws_single.returncode, 0, ok_ws_single.stderr)
            expected_single_id = hashlib.sha256(
                b"codewire-local-image-disk-v1\x00"
                + struct.pack("<I", 1)
                + bytes([1])
                + bytes.fromhex(ws_single_digest.removeprefix("sha256:"))
            ).hexdigest()
            self.assertEqual(
                json.loads(ok_ws_single.stdout)["image_disk_id"],
                expected_single_id,
            )

            # 10. Workspace OCI index missing linux/amd64 fails closed.
            ws_arm_only_digest, _ = put_manifest(
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "manifests": [
                        {
                            "mediaType": "application/vnd.oci.image.manifest.v1+json",
                            "digest": "sha256:" + "5" * 64,
                            "size": 11336,
                            "platform": {"architecture": "arm64", "os": "linux"},
                        }
                    ],
                }
            )
            bad_ws_arch = run_disk_meta_with_ws(index_digest, ws_arm_only_digest)
            self.assertNotEqual(bad_ws_arch.returncode, 0)
            self.assertIn("no runnable linux/amd64 manifest", bad_ws_arch.stderr)
        finally:
            registry.stop()

    def test_validate_manifest_rejects_verity_root_hash_equal_to_dm_verity_root_hash(self) -> None:
        with tempfile.TemporaryDirectory(dir=TMP_BASE) as tmpdir:
            tmp = Path(tmpdir)
            repo = tmp / "repo"
            _, sha, tree, fps = _init_git_repo(repo)
            components = _sample_components("registry.example.test", sha, fps)
            dm_hash = components["workspace-disk"]["diskMetadata"]["dmVerityRootHash"]
            components["workspace-disk"]["diskMetadata"]["verityRootHash"] = dm_hash
            comp_path = tmp / "components.json"
            comp_path.write_text(json.dumps(components), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(MANIFEST_SCRIPT),
                    "generate",
                    "--source-sha",
                    sha,
                    "--source-tree",
                    tree,
                    "--main-ci-run",
                    "100",
                    "--registry",
                    "registry.example.test",
                    "--components-json",
                    str(comp_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("must not equal dmVerityRootHash", proc.stderr)


if __name__ == "__main__":
    unittest.main()
