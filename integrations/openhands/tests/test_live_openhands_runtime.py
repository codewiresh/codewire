"""Gated live end-to-end test harness against codewire.sh.

Skipped unconditionally during offline CI runs. Enable manually with:

    export CODEWIRE_OPENHANDS_LIVE_TEST=1
    export CODEWIRE_API_KEY="<your-codewire-api-key>"
    # Optional: override base image / preset / OpenHands action server image
    # export CODEWIRE_OPENHANDS_LIVE_IMAGE="python:3.12-slim"
    # export CODEWIRE_OPENHANDS_LIVE_ACTION_SERVER_IMAGE="docker.all-hands.dev/all-hands-ai/runtime:..."
"""

from __future__ import annotations

import asyncio
import os
import time
import unittest
import uuid
import zipfile

from codewire_openhands import CodewireRuntime
from codewire_openhands._compat import (
    CmdOutputObservation,
    CmdRunAction,
    FileEditAction,
    FileEditObservation,
    FileReadAction,
    FileReadObservation,
    FileWriteAction,
    FileWriteObservation,
)

_LIVE_ENABLED = os.environ.get("CODEWIRE_OPENHANDS_LIVE_TEST", "").strip().lower() in {
    "1",
    "true",
    "yes",
}


@unittest.skipUnless(
    _LIVE_ENABLED,
    "Set CODEWIRE_OPENHANDS_LIVE_TEST=1 with Codewire credentials to run live sandbox tests",
)
class LiveCodewireOpenHandsTests(unittest.TestCase):
    def test_live_coding_task_bridge_lifecycle(self) -> None:
        image = os.environ.get("CODEWIRE_OPENHANDS_LIVE_IMAGE", "python:3.12-slim")
        sid = f"live-{uuid.uuid4().hex[:8]}"
        rt = CodewireRuntime(
            sid=sid,
            mode="bridge",
            image=image,
            timeout=600,
            restrict_paths_to_workspace=True,
        )
        snap_id: str | None = None
        sandbox_ref = None
        try:
            asyncio.run(rt.connect())
            sandbox_ref = rt.sandbox
            rt.check_if_alive()

            # 1. Create a buggy module and unit test inside the live microVM.
            w1 = rt.write(
                FileWriteAction(
                    path="calc.py",
                    content="def add(a: int, b: int) -> int:\n    return a - b\n",
                )
            )
            self.assertIsInstance(w1, FileWriteObservation)
            w2 = rt.write(
                FileWriteAction(
                    path="test_calc.py",
                    content=(
                        "import unittest\n"
                        "from calc import add\n\n"
                        "class CalcTests(unittest.TestCase):\n"
                        "    def test_add(self):\n"
                        "        self.assertEqual(add(2, 3), 5)\n"
                    ),
                )
            )
            self.assertIsInstance(w2, FileWriteObservation)

            # 2. Observe initial failing test.
            failing = rt.run(CmdRunAction(command="python3 -m unittest test_calc.py"))
            self.assertIsInstance(failing, CmdOutputObservation)
            self.assertNotEqual(failing.exit_code, 0)

            # 3. Edit the bug and verify test passes.
            edit = rt.edit(
                FileEditAction(
                    path="calc.py",
                    command="str_replace",
                    old_str="return a - b",
                    new_str="return a + b",
                )
            )
            self.assertIsInstance(edit, FileEditObservation)
            passing = rt.run(CmdRunAction(command="python3 -m unittest test_calc.py"))
            self.assertIsInstance(passing, CmdOutputObservation)
            self.assertEqual(passing.exit_code, 0)

            # 4. Pause/resume and verify workspace state persists.
            rt.pause()
            rt.resume()
            read_after = rt.read(FileReadAction(path="calc.py"))
            self.assertIsInstance(read_after, FileReadObservation)
            self.assertIn("return a + b", read_after.content)

            # 5. Archive copy_from check while running.
            archive_path = rt.copy_from("/workspace")
            try:
                with zipfile.ZipFile(archive_path, "r") as zf:
                    self.assertIn("calc.py", zf.namelist())
            finally:
                archive_path.unlink(missing_ok=True)

            # 6. Hosted disk snapshots require a stopped environment; stop first,
            #    capture snapshot, wait for ready, then clean up snapshot in finally.
            sandbox_ref.stop()
            sandbox_ref.refresh()
            rt._wait_until_stopped_sync(sandbox_ref)
            snap = rt.snapshot(f"oh-{sid}")
            snap_id = getattr(snap, "id", "")
            self.assertTrue(snap_id)

            from codewire.v1.snapshot_pb2 import (
                SNAPSHOT_STATE_CAPTURING,
                SNAPSHOT_STATE_READY,
                GetSnapshotRequest,
            )

            deadline = time.monotonic() + 180.0
            final_state = None
            while time.monotonic() < deadline:
                resp = sandbox_ref._context.unary(
                    sandbox_ref._snapshots.get_snapshot,
                    GetSnapshotRequest(
                        org_id=sandbox_ref._context.resolve_org_id(),
                        snapshot_id=snap_id,
                    ),
                )
                final_state = resp.snapshot.state
                if final_state != SNAPSHOT_STATE_CAPTURING:
                    break
                time.sleep(2.0)
            self.assertEqual(final_state, SNAPSHOT_STATE_READY)
        finally:
            if snap_id and sandbox_ref is not None:
                try:
                    from codewire.v1.snapshot_pb2 import DeleteSnapshotRequest

                    sandbox_ref._context.unary(
                        sandbox_ref._snapshots.delete_snapshot,
                        DeleteSnapshotRequest(
                            org_id=sandbox_ref._context.resolve_org_id(),
                            snapshot_id=snap_id,
                        ),
                    )
                except Exception:
                    pass
            rt.close()

    def test_live_action_server_mode_if_configured(self) -> None:
        action_image = os.environ.get("CODEWIRE_OPENHANDS_LIVE_ACTION_SERVER_IMAGE", "").strip()
        if not action_image:
            self.skipTest("Set CODEWIRE_OPENHANDS_LIVE_ACTION_SERVER_IMAGE to test action_server mode")

        sid = f"live-as-{uuid.uuid4().hex[:8]}"
        rt = CodewireRuntime(
            sid=sid,
            mode="action_server",
            image=action_image,
            timeout=600,
        )
        try:
            asyncio.run(rt.connect())
            rt.check_if_alive()
            self.assertTrue(rt.api_url.startswith("https://"))
            obs = rt.run(CmdRunAction(command="echo codewire-openhands-ok"))
            self.assertIsInstance(obs, CmdOutputObservation)
            self.assertEqual(obs.exit_code, 0)
            self.assertIn("codewire-openhands-ok", obs.content)
        finally:
            rt.close()


if __name__ == "__main__":
    unittest.main()
