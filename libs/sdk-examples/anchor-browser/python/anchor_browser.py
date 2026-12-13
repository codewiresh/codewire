"""Runs an Anchor Browser web task from a locked Codewire sandbox whose
ANCHORBROWSER_API_KEY stays outside the VM behind Codewire's front-door proxy.

Reads CODEWIRE_API_KEY (or CODEWIRE_JWT_TOKEN), CODEWIRE_ORGANIZATION_ID, and
ANCHORBROWSER_API_KEY (or ANCHOR_API_KEY on the first run to store the secret).
Set CODEWIRE_ANCHOR_SNAPSHOT to boot directly from a warm snapshot with the
Anchor SDK preinstalled.

    python anchor_browser.py
"""

from __future__ import annotations

import os
import sys
import time

from codewire import Codewire

SECRET_PROJECT = os.environ.get("CODEWIRE_SECRET_PROJECT", "anchor").strip() or "anchor"
NETWORK_POLICY = (
    os.environ.get("CODEWIRE_NETWORK_POLICY", "anchor-only").strip() or "anchor-only"
)

TASK_SCRIPT = """\
from anchorbrowser import Anchorbrowser

client = Anchorbrowser()
session = client.sessions.create_session(
    session={"timeout": {"max_duration": 10, "idle_timeout": 3}}
)
try:
    result = client.tools.perform_web_task(
        session_id=session.data.id,
        prompt="Return the title and price of the first three books",
        url="https://books.toscrape.com",
    )
    print(result.data.result)
finally:
    client.sessions.delete_session(session.data.id)
    print("anchor session ended")
"""


def ensure_anchor_secret(client: Codewire) -> None:
    project = next(
        (item for item in client.secret_projects.list() if item["name"] == SECRET_PROJECT),
        None,
    )
    if project is None:
        project = client.secret_projects.create(SECRET_PROJECT)

    api_key = (
        os.environ.get("ANCHORBROWSER_API_KEY", "").strip()
        or os.environ.get("ANCHOR_API_KEY", "").strip()
    )
    if api_key:
        client.secret_projects.set_secret(
            project["id"],
            "ANCHORBROWSER_API_KEY",
            api_key,
            binding={
                "hosts": ["api.anchorbrowser.io"],
                "header": {"headers": ["anchor-api-key"], "scheme": "none"},
            },
        )
        return

    existing = client.secret_projects.list_secrets(project["id"])
    if not any(secret["key"] == "ANCHORBROWSER_API_KEY" for secret in existing):
        raise RuntimeError(
            f"ANCHORBROWSER_API_KEY is not stored in secret project {SECRET_PROJECT!r}; "
            "export ANCHORBROWSER_API_KEY on the first run"
        )


def ensure_anchor_policy(client: Codewire) -> None:
    if any(policy["name"] == NETWORK_POLICY for policy in client.network_policies.list()):
        return
    client.network_policies.create(
        NETWORK_POLICY,
        [
            {"target": "api.anchorbrowser.io", "ports": [443]},
            {"target": "connect.anchorbrowser.io", "ports": [443]},
        ],
    )


def lock_sandbox_to_anchor(client: Codewire, sandbox_id: str) -> str:
    deadline = time.monotonic() + 15.0
    while True:
        status = client.network_policies.select(sandbox_id, NETWORK_POLICY)
        enforcement = status["enforcement"]
        if enforcement == "failed_closed":
            raise RuntimeError(
                f"network policy failed closed: {status.get('failure_code')}"
            )
        if enforcement not in ("enforcing", "unconfirmed") or time.monotonic() >= deadline:
            return enforcement
        time.sleep(0.5)


def run_anchor_task() -> None:
    snapshot_id = os.environ.get("CODEWIRE_ANCHOR_SNAPSHOT", "").strip() or None
    with Codewire(timeout=300) as client:
        ensure_anchor_secret(client)
        ensure_anchor_policy(client)

        sandbox = client.sandboxes.create(
            name="python-sdk-anchor-browser",
            snapshot=snapshot_id,
            image=None if snapshot_id else "workspace",
            secrets=SECRET_PROJECT,
            network_policy=NETWORK_POLICY if snapshot_id else None,
            timeout=600,
        )
        print("created", sandbox.id)
        try:
            if not snapshot_id:
                sandbox.commands.run(
                    "pip install -q 'anchorbrowser>=1.0'",
                    timeout=300,
                    check=True,
                )
            enforcement = lock_sandbox_to_anchor(client, sandbox.id)

            sandbox.files.write("/workspace/task.py", TASK_SCRIPT)
            result = sandbox.commands.run(
                ["python3", "/workspace/task.py"],
                timeout=300,
                check=True,
            )
            print(result.stdout, end="")

            probe = sandbox.commands.run(
                ["curl", "-fsS", "--max-time", "8", "-o", "/dev/null", "https://example.org"],
                timeout=20,
            )
            if enforcement == "enforced" and probe.exit_code == 0:
                raise RuntimeError("expected https://example.org to be blocked by policy")
            print(f"example.org blocked (curl exit {probe.exit_code})")
        finally:
            sandbox.delete()
            print("deleted", sandbox.id)


if __name__ == "__main__":
    try:
        run_anchor_task()
    except Exception as error:  # noqa: BLE001 - report any failure and exit non-zero
        print(f"anchor-browser example failed: {error}", file=sys.stderr)
        sys.exit(1)
