#!/usr/bin/env python3
"""Unit tests for scripts/ci/images/workspace-disk-source.py (#5638)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / "scripts/ci/images/workspace-disk-source.py"
WORKSPACE_PIN_REL = Path("crates/codewire-workspace-image/src/pin.rs")


class WorkspaceDiskSourceTests(unittest.TestCase):
    def run_tool(
        self,
        *args: str,
        env_extra: dict[str, str | None] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        if env_extra:
            for key, value in env_extra.items():
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
        return subprocess.run(
            [sys.executable, "-I", str(TOOL), *args],
            capture_output=True,
            text=True,
            env=env,
        )

    def make_fixture(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="cw-disk-src-"))
        self.addCleanup(shutil.rmtree, directory, True)
        (directory / WORKSPACE_PIN_REL).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / WORKSPACE_PIN_REL, directory / WORKSPACE_PIN_REL)
        return directory

    def test_checked_in_pin_passes_check(self) -> None:
        result = self.run_tool("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("canonical workspace pin (sha256:", result.stdout)

    def test_show_resolves_canonical_workspace_image_pin(self) -> None:
        fixture = self.make_fixture()
        env = {"CODEWIRE_IMAGE_REGISTRY": "registry.example.invalid"}
        digest = self.run_tool("--root", str(fixture), "show", "digest", env_extra=env)
        public = self.run_tool("--root", str(fixture), "show", "public-image", env_extra=env)
        harbor = self.run_tool("--root", str(fixture), "show", "harbor-image", env_extra=env)
        self.assertEqual(digest.returncode, 0, digest.stderr)
        self.assertEqual(public.returncode, 0, public.stderr)
        self.assertEqual(harbor.returncode, 0, harbor.stderr)
        pinned_digest = digest.stdout.strip()
        self.assertTrue(pinned_digest.startswith("sha256:"))
        self.assertEqual(public.stdout.strip(), f"ghcr.io/codewiresh/workspace@{pinned_digest}")
        self.assertEqual(
            harbor.stdout.strip(),
            f"registry.example.invalid/codewire/workspace@{pinned_digest}",
        )

    def test_harbor_image_requires_valid_registry_host(self) -> None:
        fixture = self.make_fixture()
        for bad in (None, "", "registry.example.invalid/path", "https://registry.example.invalid"):
            result = self.run_tool(
                "--root",
                str(fixture),
                "show",
                "harbor-image",
                env_extra={"CODEWIRE_IMAGE_REGISTRY": bad},
            )
            self.assertNotEqual(result.returncode, 0, f"accepted {bad!r}")

    def test_missing_malformed_or_symlink_pin_fails_closed(self) -> None:
        fixture = self.make_fixture()
        pin_path = fixture / WORKSPACE_PIN_REL
        pin_path.write_text("not a valid pin\n", encoding="utf-8")
        result = self.run_tool("--root", str(fixture), "check")
        self.assertNotEqual(result.returncode, 0)

        target = fixture / "elsewhere"
        shutil.copyfile(ROOT / WORKSPACE_PIN_REL, target)
        pin_path.unlink()
        pin_path.symlink_to(target)
        result = self.run_tool("--root", str(fixture), "check")
        self.assertNotEqual(result.returncode, 0)

        pin_path.unlink()
        result = self.run_tool("--root", str(fixture), "check")
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
