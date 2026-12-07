"""Offline unit and conformance tests for ``codewire-cased``."""

from __future__ import annotations

import ast
import asyncio
import os
import posixpath
import tempfile
import tomllib
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codewire_cased import (
    CodewireProvider,
    CodewireProviderConfig,
    SandboxConfig,
    SandboxNotFoundError,
    SandboxState,
)


class FakeNotFoundError(Exception):
    status = 404
    reason = "NOT_FOUND"


class FakePermissionError(Exception):
    status = 403
    reason = "PERMISSION_DENIED"


class FakeTimeoutError(Exception):
    status = 504
    reason = "TIMEOUT"


@dataclass
class FakeCommandResult:
    exit_code: int
    stdout: str
    stderr: str


class FakeFiles:
    def __init__(self, fail_write_many: Exception | None = None) -> None:
        self.files: dict[str, bytes] = {}
        self.dirs: set[str] = {"/", "/workspace"}
        self.symlinks: set[str] = set()
        self.fail_write_many = fail_write_many
        self.injected_list_entries: dict[str, list[dict[str, Any]]] = {}

    def _ensure_parents(self, path: str) -> None:
        cur = posixpath.dirname(path)
        while cur and cur not in self.dirs:
            self.dirs.add(cur)
            parent = posixpath.dirname(cur)
            if parent == cur:
                break
            cur = parent

    def make_dir(self, path: str, *, parents: bool = True, mode: int = 0) -> None:
        norm = posixpath.normpath(path)
        if parents:
            self._ensure_parents(norm)
        self.dirs.add(norm)

    def write(self, path: str, data: str | bytes) -> None:
        norm = posixpath.normpath(path)
        self._ensure_parents(norm)
        self.files[norm] = data.encode("utf-8") if isinstance(data, str) else bytes(data)

    def write_many(self, files: list[tuple[str, bytes]]) -> list[dict[str, Any]]:
        if self.fail_write_many is not None:
            raise self.fail_write_many
        written = []
        for path, data in files:
            self.write(path, data)
            written.append({"path": path, "size": len(data)})
        return written

    def read_bytes(self, path: str) -> bytes:
        norm = posixpath.normpath(path)
        if norm not in self.files:
            raise FakeNotFoundError(f"missing: {norm}")
        return self.files[norm]

    def stat(self, path: str) -> dict[str, Any]:
        norm = posixpath.normpath(path)
        if norm in self.symlinks:
            return {"name": posixpath.basename(norm), "is_dir": False, "is_symlink": True, "size": 0}
        if norm in self.dirs:
            return {"name": posixpath.basename(norm) or "/", "is_dir": True, "is_symlink": False, "size": 0}
        if norm in self.files:
            return {
                "name": posixpath.basename(norm),
                "is_dir": False,
                "is_symlink": False,
                "size": len(self.files[norm]),
            }
        raise FakeNotFoundError(f"missing: {norm}")

    def list(self, path: str) -> list[dict[str, Any]]:
        norm = posixpath.normpath(path)
        if norm in self.injected_list_entries:
            return list(self.injected_list_entries[norm])
        entries: dict[str, dict[str, Any]] = {}
        prefix = "/" if norm == "/" else norm + "/"
        for d in sorted(self.dirs):
            if d != norm and d.startswith(prefix):
                rel = d[len(prefix) :]
                if "/" not in rel:
                    entries[rel] = {"name": rel, "is_dir": True, "is_symlink": False, "size": 0}
        for s in sorted(self.symlinks):
            if s.startswith(prefix):
                rel = s[len(prefix) :]
                if "/" not in rel:
                    entries[rel] = {"name": rel, "is_dir": False, "is_symlink": True, "size": 0}
        for f, data in sorted(self.files.items()):
            if f.startswith(prefix):
                rel = f[len(prefix) :]
                if "/" not in rel:
                    entries[rel] = {
                        "name": rel,
                        "is_dir": False,
                        "is_symlink": False,
                        "size": len(data),
                    }
        return list(entries.values())


class FakeCommands:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.next_result = FakeCommandResult(exit_code=0, stdout="ok\n", stderr="")
        self.next_error: BaseException | None = None
        self.stream_chunks: list[tuple[str, str]] = []

    def run(
        self,
        cmd: str | list[str],
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        on_stdout: Any = None,
        on_stderr: Any = None,
    ) -> FakeCommandResult:
        self.calls.append({"cmd": cmd, "cwd": cwd, "env": env, "timeout": timeout})
        if self.next_error is not None:
            err = self.next_error
            self.next_error = None
            raise err
        if self.stream_chunks:
            for stream, chunk in self.stream_chunks:
                if stream == "stdout" and on_stdout:
                    on_stdout(chunk)
                elif stream == "stderr" and on_stderr:
                    on_stderr(chunk)
        else:
            if on_stdout and self.next_result.stdout:
                on_stdout(self.next_result.stdout)
            if on_stderr and self.next_result.stderr:
                on_stderr(self.next_result.stderr)
        return self.next_result


class FakePorts:
    def __init__(self, sandbox_id: str) -> None:
        self._sandbox_id = sandbox_id
        self.calls: list[dict[str, Any]] = []

    def url(self, port: int, *, access: str | None = None) -> str:
        self.calls.append({"port": port, "access": access})
        return f"https://{port}-{self._sandbox_id}.preview.codewire.sh"


class FakeCodewireSandbox:
    registry: dict[str, FakeCodewireSandbox] = {}
    create_calls: list[dict[str, Any]] = []
    next_fail_write_many: Exception | None = None
    counter = 0

    def __init__(
        self,
        sandbox_id: str,
        *,
        labels: dict[str, str] | None = None,
        state: str = "running",
        name: str | None = None,
        fail_write_many: Exception | None = None,
    ) -> None:
        self.id = sandbox_id
        self.org_id = "org-test"
        self.name = name
        self.state = state
        self.labels = dict(labels or {})
        self.commands = FakeCommands()
        self.files = FakeFiles(fail_write_many=fail_write_many)
        self.ports = FakePorts(sandbox_id)
        self.deleted = False
        self.closed = False
        self.snapshots: list[str | None] = []

    @classmethod
    def reset(cls) -> None:
        cls.registry = {}
        cls.create_calls = []
        cls.next_fail_write_many = None
        cls.counter = 0

    @classmethod
    def create(cls, **kwargs: Any) -> FakeCodewireSandbox:
        cls.counter += 1
        cls.create_calls.append(kwargs)
        sid = f"sbx-{cls.counter}"
        fail_wm = cls.next_fail_write_many
        cls.next_fail_write_many = None
        sbx = cls(
            sid,
            labels=kwargs.get("labels"),
            name=kwargs.get("name"),
            fail_write_many=fail_wm,
        )
        cls.registry[sid] = sbx
        return sbx

    @classmethod
    def get(cls, sandbox_id: str, **kwargs: Any) -> FakeCodewireSandbox:
        sbx = cls.registry.get(sandbox_id)
        if sbx is None or sbx.deleted:
            raise FakeNotFoundError(f"not found: {sandbox_id}")
        return sbx

    @classmethod
    def list(cls, *, labels: dict[str, str] | None = None, **kwargs: Any) -> list[FakeCodewireSandbox]:
        out = []
        for sbx in cls.registry.values():
            if sbx.deleted:
                continue
            if labels and not all(sbx.labels.get(k) == v for k, v in labels.items()):
                continue
            out.append(sbx)
        return out

    def delete(self) -> None:
        if self.deleted:
            raise FakeNotFoundError(f"already deleted: {self.id}")
        self.deleted = True
        self.state = "terminated"

    def snapshot(self, name: str | None = None) -> dict[str, Any]:
        self.snapshots.append(name)
        return {"id": f"snap-{len(self.snapshots)}", "name": name or "auto", "state": "ready"}

    def close(self) -> None:
        self.closed = True


class TestCasedConfig(unittest.TestCase):
    def test_env_resolution_and_validation(self) -> None:
        cfg = CodewireProviderConfig.resolve(
            environ={
                "CODEWIRE_CASED_IMAGE": "python:3.12-slim",
                "CODEWIRE_CASED_WORKDIR": "/app/src/",
                "CODEWIRE_CASED_TIMEOUT": "900",
                "CODEWIRE_CASED_WAIT_TIMEOUT": "45.5",
                "CODEWIRE_CASED_NETWORK_POLICY": "locked",
                "CODEWIRE_CASED_MAX_OUTPUT_BYTES": "2048",
                "CODEWIRE_CASED_MAX_FILE_BYTES": "4096",
            }
        )
        self.assertEqual(cfg.image, "python:3.12-slim")
        self.assertEqual(cfg.working_directory, "/app/src")
        self.assertEqual(cfg.timeout, 900)
        self.assertEqual(cfg.wait_timeout, 45.5)
        self.assertEqual(cfg.network_policy, "locked")
        self.assertEqual(cfg.max_output_bytes, 2048)
        self.assertEqual(cfg.max_file_bytes, 4096)

    def test_rejects_both_preset_and_preset_id(self) -> None:
        with self.assertRaisesRegex(ValueError, "preset or preset_id"):
            CodewireProviderConfig.resolve(preset="python", preset_id="pre_123")

    def test_rejects_relative_workdir(self) -> None:
        with self.assertRaisesRegex(ValueError, "absolute POSIX path"):
            CodewireProviderConfig.resolve(working_directory="relative/dir")

    def test_pyproject_declares_sandboxes_provider_entry_point(self) -> None:
        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        eps = data.get("project", {}).get("entry-points", {}).get("sandboxes.providers", {})
        self.assertEqual(eps.get("codewire"), "codewire_cased:CodewireProvider")

    def test_create_kwargs_match_python_sdk_sandbox_create_signature(self) -> None:
        sdk_sandbox_py = (
            Path(__file__).resolve().parents[3] / "libs" / "sdk-python" / "codewire" / "sandbox.py"
        )
        if not sdk_sandbox_py.is_file():
            self.skipTest("libs/sdk-python not adjacent in standalone packaging")
        tree = ast.parse(sdk_sandbox_py.read_text(encoding="utf-8"))
        create_params: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == "Sandbox":
                for item in node.body:
                    if isinstance(item, ast.FunctionDef) and item.name == "create":
                        create_params = {arg.arg for arg in item.args.kwonlyargs}
        provider = CodewireProvider(
            image="python:3.12-slim",
            snapshot="snap_1",
            working_directory="/work",
            timeout=600,
            wait_timeout=120,
            network_policy="locked",
            isolation_tier="standard",
            visibility="private",
            profile="dev",
            network="default",
            default_env={"A": "1"},
            default_labels={"suite": "cased"},
            resources={"cpu": 2, "memory_mib": 2048},
            api_key="cw_test",
            organization_id="org_test",
            api_url="https://api.codewire.sh",
            sandbox_cls=FakeCodewireSandbox,
        )
        kwargs, _ = provider._build_create_kwargs(
            SandboxConfig(name="demo") if hasattr(SandboxConfig, "name") else SandboxConfig(),
            {"name": "demo"},
        )
        unknown = set(kwargs.keys()) - create_params
        self.assertEqual(unknown, set(), f"Unknown Sandbox.create kwargs: {sorted(unknown)}")


class TestCasedProvider(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        FakeCodewireSandbox.reset()

    async def test_lifecycle_create_get_list_find_destroy(self) -> None:
        provider = CodewireProvider(
            image="python:3.12-slim",
            default_labels={"team": "ml"},
            sandbox_cls=FakeCodewireSandbox,
        )
        sbx = await provider.create_sandbox(
            SandboxConfig(
                labels={"task": "eval-1"},
                env_vars={"FOO": "bar"},
                timeout_seconds=300,
                cpu_cores=2,
                memory_mb=4096,
                disk_gb=20,
                working_dir="/work",
            )
        )
        self.assertEqual(sbx.id, "sbx-1")
        self.assertEqual(sbx.provider, "codewire")
        self.assertEqual(sbx.state, SandboxState.RUNNING)
        self.assertEqual(sbx.labels["sandboxes.provider"], "codewire")
        self.assertEqual(sbx.labels["team"], "ml")
        self.assertEqual(sbx.labels["task"], "eval-1")

        call = FakeCodewireSandbox.create_calls[0]
        self.assertEqual(call["image"], "python:3.12-slim")
        self.assertEqual(call["working_directory"], "/work")
        self.assertEqual(call["timeout"], 300)
        self.assertEqual(call["env"], {"FOO": "bar"})
        self.assertEqual(call["resources"], {"cpu": 2.0, "memory_mib": 4096, "disk_gib": 20})

        fetched = await provider.get_sandbox("sbx-1")
        self.assertIsNotNone(fetched)
        assert fetched is not None
        self.assertEqual(fetched.id, "sbx-1")

        self.assertIsNone(await provider.get_sandbox("sbx-missing"))

        listed = await provider.list_sandboxes(labels={"task": "eval-1"})
        self.assertEqual([item.id for item in listed], ["sbx-1"])

        reused = await provider.get_or_create_sandbox(SandboxConfig(labels={"task": "eval-1"}))
        self.assertEqual(reused.id, "sbx-1")
        self.assertEqual(len(FakeCodewireSandbox.create_calls), 1)

        snap = await provider.snapshot_sandbox("sbx-1", name="checkpoint-1")
        self.assertEqual(snap["name"], "checkpoint-1")

        url = await provider.get_preview_url("sbx-1", 8080, access="private")
        self.assertEqual(url, "https://8080-sbx-1.preview.codewire.sh")

        self.assertTrue(await provider.destroy_sandbox("sbx-1"))
        self.assertFalse(await provider.destroy_sandbox("sbx-1"))
        self.assertTrue(FakeCodewireSandbox.registry["sbx-1"].closed)
        await provider.close()

    async def test_partial_init_cleanup_on_setup_failure(self) -> None:
        FakeCodewireSandbox.next_fail_write_many = RuntimeError("disk full")
        provider = CodewireProvider(image="python:3.12-slim", sandbox_cls=FakeCodewireSandbox)
        with self.assertRaisesRegex(RuntimeError, "disk full"):
            await provider.create_sandbox(
                SandboxConfig(),
                setup_files={"init.py": "print('hi')"},
            )
        leaked = FakeCodewireSandbox.registry["sbx-1"]
        self.assertTrue(leaked.deleted)
        self.assertTrue(leaked.closed)

    async def test_execute_command_safe_user_and_output_cap(self) -> None:
        provider = CodewireProvider(
            image="python:3.12-slim",
            max_output_bytes=10,
            sandbox_cls=FakeCodewireSandbox,
        )
        sbx = await provider.create_sandbox(SandboxConfig())
        fake = FakeCodewireSandbox.registry[sbx.id]
        fake.commands.next_result = FakeCommandResult(
            exit_code=0,
            stdout="0123456789abcdef",
            stderr="err",
        )

        res = await provider.execute_command(
            sbx.id,
            ["echo", "hello world; rm -rf /"],
            cwd="sub",
            env_vars={"A": "1"},
            timeout=15,
            user="runner",
        )
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, "0123456789")
        self.assertEqual(res.stderr, "")
        self.assertTrue(res.truncated)

        recorded = fake.commands.calls[-1]
        self.assertEqual(recorded["cwd"], "/workspace/sub")
        self.assertEqual(
            recorded["cmd"],
            ["su", "-s", "/bin/sh", "runner", "-c", "echo 'hello world; rm -rf /'"],
        )

        for bad_user in ("-root", "alice\nid", "bob\x00", ""):
            with self.assertRaises(ValueError):
                await provider.execute_command(sbx.id, ["id"], user=bad_user)

        fake.commands.next_error = FakeTimeoutError("timed out")
        with self.assertRaises(TimeoutError):
            await provider.execute_command(sbx.id, ["sleep", "99"], timeout=1)

        fake.commands.next_error = FakePermissionError("denied")
        with self.assertRaises(PermissionError):
            await provider.execute_command(sbx.id, ["cat", "/etc/shadow"])

        with self.assertRaises(SandboxNotFoundError):
            await provider.execute_command("sbx-unknown", ["echo", "hi"])

        await provider.close()

    async def test_stream_execution_caps_total_output(self) -> None:
        provider = CodewireProvider(
            image="python:3.12-slim",
            max_output_bytes=8,
            sandbox_cls=FakeCodewireSandbox,
        )
        sbx = await provider.create_sandbox(SandboxConfig())
        fake = FakeCodewireSandbox.registry[sbx.id]
        fake.commands.stream_chunks = [
            ("stdout", "12345"),
            ("stderr", "67890"),
            ("stdout", "ignored"),
        ]
        chunks = []
        async for chunk in provider.stream_execution(sbx.id, ["python3", "run.py"]):
            chunks.append(chunk)
        self.assertEqual("".join(chunks), "12345678")
        await provider.close()

    async def test_upload_download_file_and_dir_security_guards(self) -> None:
        provider = CodewireProvider(
            image="python:3.12-slim",
            max_file_bytes=64,
            sandbox_cls=FakeCodewireSandbox,
        )
        sbx = await provider.create_sandbox(SandboxConfig())
        fake = FakeCodewireSandbox.registry[sbx.id]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local_src = root / "hello.txt"
            local_src.write_text("hello codewire", encoding="utf-8")
            self.assertTrue(await provider.upload_file(sbx.id, local_src, "nested/hello.txt"))
            self.assertEqual(fake.files.files["/workspace/nested/hello.txt"], b"hello codewire")

            # Oversized upload rejected
            big = root / "big.bin"
            big.write_bytes(b"x" * 100)
            with self.assertRaisesRegex(ValueError, "max_file_bytes"):
                await provider.upload_file(sbx.id, big, "big.bin")

            # Download back
            local_dst = root / "out" / "hello.txt"
            self.assertTrue(await provider.download_file(sbx.id, "nested/hello.txt", local_dst))
            self.assertEqual(local_dst.read_text(encoding="utf-8"), "hello codewire")

            # Remote symlink refused
            fake.files.symlinks.add("/workspace/evil-link")
            with self.assertRaisesRegex(ValueError, "remote symlink"):
                await provider.download_file(sbx.id, "evil-link", root / "evil.txt")

            # Upload dir refuses symlink escaping source_dir
            outside = root / "secret.txt"
            outside.write_text("secret", encoding="utf-8")
            src_dir = root / "upload_tree"
            src_dir.mkdir()
            os.symlink(outside, src_dir / "leak.txt")
            with self.assertRaisesRegex(ValueError, "escaping source_dir"):
                await provider.upload_dir(sbx.id, src_dir, "/workspace/tree")

            # Download dir refuses path traversal entry names
            fake.files.injected_list_entries["/workspace/evil_dir"] = [
                {"name": "../escape.txt", "is_dir": False, "is_symlink": False, "size": 4},
            ]
            with self.assertRaisesRegex(ValueError, "Unsafe remote entry name"):
                await provider.download_dir(sbx.id, "/workspace/evil_dir", root / "dl_tree")

        await provider.close()


if __name__ == "__main__":
    unittest.main()
