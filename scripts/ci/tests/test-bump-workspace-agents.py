#!/usr/bin/env python3
"""Unit and integration tests for scripts/ci/images/bump-workspace-agents.py."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TOOL_PATH = ROOT / "scripts/ci/images/bump-workspace-agents.py"

spec = importlib.util.spec_from_file_location("bump_workspace_agents", TOOL_PATH)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

BASE_DEPS = {
    "@anthropic-ai/claude-code": "2.1.332",
    "@earendil-works/pi-coding-agent": "1.0.0",
    "@earendil-works/pi-durable": "1.7.0",
    "@google/gemini-cli": "0.62.0",
    "@moonshot-ai/kimi-code": "2.1.1",
    "@openai/codex": "0.172.0",
    "@sourcegraph/amp": "0.0.1794830433-g119204",
}


def make_manifest(deps: dict[str, str] | None = None, allow_scripts: dict[str, bool] | None = None) -> dict:
    d = dict(deps or BASE_DEPS)
    a = dict(allow_scripts) if allow_scripts is not None else {
        f"@ampcode/cli@{d['@sourcegraph/amp']}": True,
        f"@anthropic-ai/claude-code@{d['@anthropic-ai/claude-code']}": True,
        "@github/keytar": False,
        "@google/genai": False,
        "@moonshot-ai/kimi-code": False,
        "esbuild": False,
        "node-pty": False,
        "protobufjs": False,
    }
    return {
        "name": "codewire-workspace-agents",
        "private": True,
        "license": "AGPL-3.0-only",
        "dependencies": d,
        "allowScripts": a,
    }


def make_lock(deps: dict[str, str], registry_base: str = "https://registry.npmjs.org",
              extra_packages: dict[str, dict] | None = None) -> dict:
    packages: dict[str, dict] = {"": {"name": "codewire-workspace-agents", "dependencies": dict(deps)}}
    for name, ver in sorted(deps.items()):
        packages[f"node_modules/{name}"] = {
            "version": ver,
            "resolved": f"{registry_base}/{name}/-/{name.split('/')[-1]}-{ver}.tgz",
            "integrity": "sha512-" + "a" * 86 + "==",
            "hasInstallScript": name in ("@anthropic-ai/claude-code", "@moonshot-ai/kimi-code"),
        }
    amp_ver = deps["@sourcegraph/amp"]
    packages["node_modules/@ampcode/cli"] = {
        "version": amp_ver,
        "resolved": f"{registry_base}/@ampcode/cli/-/cli-{amp_ver}.tgz",
        "integrity": "sha512-" + "b" * 86 + "==",
        "hasInstallScript": True,
    }
    if extra_packages:
        packages.update(extra_packages)
    return {"name": "codewire-workspace-agents", "lockfileVersion": 3, "packages": packages}


class FakeNpmRegistry:
    def __init__(self, versions: dict[str, str]):
        self.versions = dict(versions)
        self.server = None
        self.thread = None

    def __enter__(self) -> str:
        versions = self.versions

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = urllib.parse.unquote(self.path)
                if path.endswith("/latest"):
                    pkg = path[1:-len("/latest")]
                    if pkg in versions:
                        body = json.dumps({"name": pkg, "version": versions[pkg]}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                self.send_response(404)
                self.end_headers()

            def log_message(self, fmt, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    def __exit__(self, *exc):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()


class BumpWorkspaceAgentsTest(unittest.TestCase):
    def test_verify_real_repo_manifest_and_lockfile(self):
        rc = tool.main(["--root", str(ROOT), "verify"])
        self.assertEqual(rc, 0)

    def test_validate_manifest_rejects_unapproved_allow_script(self):
        manifest = make_manifest()
        manifest["allowScripts"]["esbuild@0.28.2"] = True
        with self.assertRaisesRegex(tool.BumpError, "unapproved package"):
            tool.validate_manifest(manifest)

    def test_validate_manifest_rejects_unpinned_allow_script(self):
        manifest = make_manifest()
        del manifest["allowScripts"][f"@anthropic-ai/claude-code@{BASE_DEPS['@anthropic-ai/claude-code']}"]
        manifest["allowScripts"]["@anthropic-ai/claude-code"] = True
        with self.assertRaisesRegex(tool.BumpError, "must pin an exact version"):
            tool.validate_manifest(manifest)

    def test_validate_manifest_rejects_semver_range(self):
        deps = dict(BASE_DEPS)
        deps["@anthropic-ai/claude-code"] = "^2.1.358"
        manifest = make_manifest(deps=deps)
        with self.assertRaisesRegex(tool.BumpError, "not an exact version"):
            tool.validate_manifest(manifest)

    def test_validate_lockfile_rejects_non_registry_url_and_links(self):
        manifest = make_manifest()
        lock = make_lock(BASE_DEPS)
        lock["packages"]["node_modules/@openai/codex"]["resolved"] = "https://evil.example/codex.tgz"
        with self.assertRaisesRegex(tool.BumpError, "non-registry resolved URL"):
            tool.validate_lockfile(manifest, lock)

        lock2 = make_lock(BASE_DEPS)
        lock2["packages"]["node_modules/@openai/codex"]["link"] = True
        with self.assertRaisesRegex(tool.BumpError, "symlink/link"):
            tool.validate_lockfile(manifest, lock2)

    def test_update_allow_scripts_updates_only_approved_and_denies_new_install_scripts(self):
        new_deps = dict(BASE_DEPS)
        new_deps["@anthropic-ai/claude-code"] = "2.1.358"
        new_deps["@sourcegraph/amp"] = "0.0.1800000000-gabcdef"
        manifest = make_manifest()
        manifest["dependencies"] = new_deps
        lock = make_lock(
            new_deps,
            extra_packages={
                "node_modules/some-new-native-dep": {
                    "version": "1.2.3",
                    "resolved": "https://registry.npmjs.org/some-new-native-dep/-/some-new-native-dep-1.2.3.tgz",
                    "integrity": "sha512-" + "c" * 86 + "==",
                    "hasInstallScript": True,
                }
            },
        )
        updated = tool.update_allow_scripts(manifest, lock)
        self.assertIs(updated["@anthropic-ai/claude-code@2.1.358"], True)
        self.assertIs(updated["@ampcode/cli@0.0.1800000000-gabcdef"], True)
        self.assertNotIn("@anthropic-ai/claude-code@2.1.332", updated)
        self.assertNotIn("@ampcode/cli@0.0.1794830433-g119204", updated)
        self.assertIs(updated["some-new-native-dep"], False)
        self.assertIs(updated["esbuild"], False)
        self.assertEqual(
            sorted(k for k, v in updated.items() if v is True),
            ["@ampcode/cli@0.0.1800000000-gabcdef", "@anthropic-ai/claude-code@2.1.358"],
        )

    def _tmp_root(self) -> Path:
        root_tmp = ROOT / ".tmp"
        root_tmp.mkdir(exist_ok=True)
        return root_tmp

    def _setup_synthetic_repo(self, tmp: Path, registry_url: str, *, osv_exit: int = 0, audit_exit: int = 0):
        repo = tmp / "repo"
        (repo / "images/workspace/agents").mkdir(parents=True)
        (repo / "crates/codewire-daemon/fixtures/agent-formats").mkdir(parents=True)
        (repo / "scripts/checks/security").mkdir(parents=True)

        tool.write_json(repo / "images/workspace/agents/package.json", make_manifest())
        tool.write_json(repo / "images/workspace/agents/package-lock.json", make_lock(BASE_DEPS, registry_url))
        tool.write_json(
            repo / "crates/codewire-daemon/fixtures/agent-formats/manifest.json",
            {"@anthropic-ai/claude-code": "2.1.332", "@openai/codex": "0.172.0"},
        )

        audit = repo / "scripts/checks/security/audit-js-supply-chain.sh"
        audit.write_text(f"#!/usr/bin/env bash\nexit {audit_exit}\n", encoding="utf-8")
        audit.chmod(0o755)

        fake_bin = tmp / "bin"
        fake_bin.mkdir()

        fake_npm = fake_bin / "npm"
        fake_npm.write_text(
            f"""#!{sys.executable}
import json, pathlib, sys
args = sys.argv[1:]
assert "--ignore-scripts" in args, f"npm called without --ignore-scripts: {{args}}"
if args[0] == "install":
    assert "--package-lock-only" in args
    pkg = json.loads(pathlib.Path("package.json").read_text())
    deps = pkg["dependencies"]
    reg = "{registry_url}"
    packages = {{"": {{"name": pkg["name"], "dependencies": deps}}}}
    for name, ver in sorted(deps.items()):
        packages[f"node_modules/{{name}}"] = {{
            "version": ver,
            "resolved": f"{{reg}}/{{name}}/-/{{name.split('/')[-1]}}-{{ver}}.tgz",
            "integrity": "sha512-" + "a" * 86 + "==",
            "hasInstallScript": name in ("@anthropic-ai/claude-code", "@moonshot-ai/kimi-code"),
        }}
    amp_ver = deps["@sourcegraph/amp"]
    packages["node_modules/@ampcode/cli"] = {{
        "version": amp_ver,
        "resolved": f"{{reg}}/@ampcode/cli/-/cli-{{amp_ver}}.tgz",
        "integrity": "sha512-" + "b" * 86 + "==",
        "hasInstallScript": True,
    }}
    pathlib.Path("package-lock.json").write_text(json.dumps({{
        "name": pkg["name"], "lockfileVersion": 3, "packages": packages
    }}, indent=2) + "\\n")
elif args[0] == "ci":
    assert "--dry-run" in args
    pkg = json.loads(pathlib.Path("package.json").read_text())
    lock = json.loads(pathlib.Path("package-lock.json").read_text())
    assert lock["packages"][""]["dependencies"] == pkg["dependencies"]
else:
    sys.exit(f"unexpected npm subcommand: {{args}}")
""",
            encoding="utf-8",
        )
        fake_npm.chmod(0o755)

        fake_osv = fake_bin / "osv-scanner"
        fake_osv.write_text(
            f"#!/usr/bin/env bash\nexit {osv_exit}\n",
            encoding="utf-8",
        )
        fake_osv.chmod(0o755)

        return repo, fake_bin

    def test_apply_end_to_end_and_rollback_on_osv_failure(self):
        latest = dict(BASE_DEPS)
        latest["@anthropic-ai/claude-code"] = "2.1.358"
        latest["@sourcegraph/amp"] = "0.0.1800000000-gabcdef"

        with FakeNpmRegistry(latest) as reg_url, tempfile.TemporaryDirectory(dir=self._tmp_root()) as td:
            tmp = Path(td)
            repo, fake_bin = self._setup_synthetic_repo(tmp, reg_url, osv_exit=0, audit_exit=0)
            env = dict(os.environ)
            env["PATH"] = f"{fake_bin}:{env['PATH']}"

            summary_file = tmp / "summary.json"
            res = subprocess.run(
                [
                    sys.executable, str(TOOL_PATH), "--root", str(repo),
                    "apply", "--registry-url", reg_url, "--summary-out", str(summary_file),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            summary = json.loads(summary_file.read_text(encoding="utf-8"))
            self.assertTrue(summary["changed"])
            self.assertEqual(
                summary["updates"],
                {
                    "@anthropic-ai/claude-code": {"from": "2.1.332", "to": "2.1.358"},
                    "@sourcegraph/amp": {"from": "0.0.1794830433-g119204", "to": "0.0.1800000000-gabcdef"},
                },
            )
            self.assertTrue(summary["agent_formats_updated"])

            pkg = json.loads((repo / "images/workspace/agents/package.json").read_text(encoding="utf-8"))
            self.assertEqual(pkg["dependencies"]["@anthropic-ai/claude-code"], "2.1.358")
            self.assertIs(pkg["allowScripts"]["@anthropic-ai/claude-code@2.1.358"], True)
            self.assertIs(pkg["allowScripts"]["@ampcode/cli@0.0.1800000000-gabcdef"], True)
            self.assertNotIn("@anthropic-ai/claude-code@2.1.332", pkg["allowScripts"])
            self.assertEqual(
                sorted(k for k, v in pkg["allowScripts"].items() if v is True),
                ["@ampcode/cli@0.0.1800000000-gabcdef", "@anthropic-ai/claude-code@2.1.358"],
            )
            formats = json.loads(
                (repo / "crates/codewire-daemon/fixtures/agent-formats/manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(formats["@anthropic-ai/claude-code"], "2.1.358")
            self.assertEqual(formats["@openai/codex"], "0.172.0")

        # OSV failure must fail closed and roll back all modified files.
        with FakeNpmRegistry(latest) as reg_url, tempfile.TemporaryDirectory(dir=self._tmp_root()) as td:
            tmp = Path(td)
            repo, fake_bin = self._setup_synthetic_repo(tmp, reg_url, osv_exit=1, audit_exit=0)
            orig_pkg = (repo / "images/workspace/agents/package.json").read_bytes()
            orig_lock = (repo / "images/workspace/agents/package-lock.json").read_bytes()
            orig_fmt = (repo / "crates/codewire-daemon/fixtures/agent-formats/manifest.json").read_bytes()
            env = dict(os.environ)
            env["PATH"] = f"{fake_bin}:{env['PATH']}"

            res = subprocess.run(
                [sys.executable, str(TOOL_PATH), "--root", str(repo), "apply", "--registry-url", reg_url],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("osv-scanner", res.stderr)
            self.assertEqual((repo / "images/workspace/agents/package.json").read_bytes(), orig_pkg)
            self.assertEqual((repo / "images/workspace/agents/package-lock.json").read_bytes(), orig_lock)
            self.assertEqual(
                (repo / "crates/codewire-daemon/fixtures/agent-formats/manifest.json").read_bytes(), orig_fmt
            )


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(BumpWorkspaceAgentsTest)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if not result.wasSuccessful():
        sys.exit(1)
    print(f"test-bump-workspace-agents: PASS tests={result.testsRun}")
