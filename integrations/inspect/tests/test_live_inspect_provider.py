"""Gated live conformance test harness for inspect-codewire against codewire.sh.

Skipped unconditionally during offline CI runs. Enable manually with:

    export CODEWIRE_INSPECT_LIVE_TEST=1
    export CODEWIRE_API_KEY="<your-codewire-api-key>"
    # Optional: override base image (default: python:3.12-slim)
    # export CODEWIRE_INSPECT_LIVE_IMAGE="python:3.12-slim"
"""

from __future__ import annotations

import os
import unittest

from inspect_codewire import CodewireSandboxConfig, CodewireSandboxEnvironment

_LIVE_ENABLED = os.environ.get("CODEWIRE_INSPECT_LIVE_TEST", "").strip().lower() in {
    "1",
    "true",
    "yes",
}


@unittest.skipUnless(
    _LIVE_ENABLED,
    "Set CODEWIRE_INSPECT_LIVE_TEST=1 with Codewire credentials to run live Inspect sandbox tests",
)
class LiveInspectCodewireConformanceTests(unittest.IsolatedAsyncioTestCase):
    async def test_live_conformance_lifecycle(self) -> None:
        image = os.environ.get("CODEWIRE_INSPECT_LIVE_IMAGE", "python:3.12-slim")
        cfg = CodewireSandboxConfig.single(
            image=image,
            working_directory="/workspace",
            timeout=600,
        )
        envs = await CodewireSandboxEnvironment.sample_init(
            task_name="inspect_live_conformance",
            config=cfg,
            metadata={},
        )
        try:
            env = envs["default"]
            self.assertIsInstance(env, CodewireSandboxEnvironment)
            assert isinstance(env, CodewireSandboxEnvironment)

            # 1. File write & read (text, binary, nested parent dirs, overwrite).
            await env.write_file("nested/hello.txt", "hello inspect\n")
            self.assertEqual(await env.read_file("nested/hello.txt", text=True), "hello inspect\n")

            await env.write_file("nested/hello.txt", "updated\n")
            self.assertEqual(await env.read_file("/workspace/nested/hello.txt", text=True), "updated\n")

            binary_payload = bytes(range(256))
            await env.write_file("nested/bytes.bin", binary_payload)
            self.assertEqual(await env.read_file("nested/bytes.bin", text=False), binary_payload)

            with self.assertRaises(FileNotFoundError):
                await env.read_file("nested/does-not-exist.txt")
            with self.assertRaises(IsADirectoryError):
                await env.read_file("/workspace/nested")
            with self.assertRaises(IsADirectoryError):
                await env.write_file("/workspace/nested", "nope")

            # 2. Command execution (stdout, stderr, cwd, env, stdin, non-zero exit).
            res = await env.exec(
                ["python3", "-c", "import os, sys; print(os.getcwd(), os.environ.get('CW_TEST'), sys.stdin.read().strip())"],
                input="from-stdin\n",
                cwd="nested",
                env={"CW_TEST": "ok"},
                timeout=30,
            )
            self.assertTrue(res.success)
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout.strip(), "/workspace/nested ok from-stdin")

            failing = await env.exec(["/bin/sh", "-c", "echo err >&2; exit 7"])
            self.assertFalse(failing.success)
            self.assertEqual(failing.returncode, 7)
            self.assertIn("err", failing.stderr)

            # 3. Connection metadata.
            conn = await env.connection()
            self.assertEqual(conn.type, "codewire")
            self.assertIn(env.sandbox_id, conn.command)
        finally:
            await CodewireSandboxEnvironment.sample_cleanup(
                task_name="inspect_live_conformance",
                config=cfg,
                environments=envs,
                interrupted=False,
            )


if __name__ == "__main__":
    unittest.main()
