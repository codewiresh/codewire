"""Mocked unit tests for the Harbor Codewire sandbox environment provider."""

from __future__ import annotations

import ast
import asyncio
import importlib
import io
import os
import posixpath
import shlex
import stat
import sys
import tarfile
import tempfile
import threading
import types
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

from codewire_harbor import CodewireEnvironment, CodewireEnvironmentConfig, ExecResult


class FakeCodewireError(Exception):
    def __init__(self, status: int, detail: str, reason: str = "") -> None:
        self.status = status
        self.detail = detail
        self.reason = reason
        super().__init__(detail)


@dataclass
class FakeCommandResult:
    exit_code: int
    stdout: str = ""
    stderr: str = ""


@dataclass
class FakeSnapshot:
    id: str
    name: str
    state: str = "ready"


@dataclass
class FakeTaskEnvConfig:
    docker_image: str | None = None
    cpus: int | float | None = None
    memory_mb: int | None = None
    storage_mb: int | None = None
    allow_internet: bool | None = None
    network_mode: str | None = None
    workdir: str | None = None
    env: dict[str, str] | None = None


class FakeSandboxCommands:
    """In-memory command runner supporting staged file/tar transfer commands."""

    def __init__(self, sandbox: FakeSandbox) -> None:
        self._sandbox = sandbox
        self.calls: list[dict[str, Any]] = []
        self.next_result: FakeCommandResult | None = None
        self.next_error: BaseException | None = None

    def _host_path(self, remote_path: str) -> Path:
        norm = posixpath.normpath(remote_path)
        return self._sandbox.fs_root / norm.lstrip("/")

    def run(
        self,
        cmd: Any,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> FakeCommandResult:
        self.calls.append({"cmd": cmd, "cwd": cwd, "env": env, "timeout": timeout, **kwargs})
        if self.next_error is not None:
            err = self.next_error
            self.next_error = None
            raise err
        if self.next_result is not None:
            res = self.next_result
            self.next_result = None
            return res

        if isinstance(cmd, str):
            if "mv -f -- " in cmd:
                parts = shlex.split(cmd.split("mv -f -- ", 1)[1])
                src = self._host_path(parts[0])
                dst = self._host_path(parts[1])
                dst.parent.mkdir(parents=True, exist_ok=True)
                src.replace(dst)
                return FakeCommandResult(0)

            if cmd.startswith("cp -f -- "):
                cp_part = cmd.split(" && ", 1)[0]
                parts = shlex.split(cp_part[len("cp -f -- ") :])
                src = self._host_path(parts[0])
                dst = self._host_path(parts[1])
                if not src.is_file():
                    return FakeCommandResult(1, stderr=f"cp: cannot stat '{parts[0]}': No such file")
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(src.read_bytes())
                return FakeCommandResult(0)

            if "tar -xzf " in cmd:
                tokens = shlex.split(cmd.split("tar -xzf ", 1)[1])
                archive_host = self._host_path(tokens[0])
                target_host = self._host_path(tokens[tokens.index("-C") + 1])
                target_host.mkdir(parents=True, exist_ok=True)
                with tarfile.open(archive_host, "r:gz") as tf:
                    tf.extractall(path=target_host, filter="data")
                return FakeCommandResult(0)

            if cmd.startswith("tar -czf "):
                tar_part = cmd.split(" && ", 1)[0]
                tokens = shlex.split(tar_part[len("tar -czf ") :])
                archive_host = self._host_path(tokens[0])
                source_host = self._host_path(tokens[tokens.index("-C") + 1])
                if not source_host.is_dir():
                    return FakeCommandResult(2, stderr=f"tar: {source_host}: No such file or directory")
                archive_host.parent.mkdir(parents=True, exist_ok=True)
                with tarfile.open(archive_host, "w:gz") as tf:
                    tf.add(source_host, arcname=".")
                return FakeCommandResult(0)

            if cmd.startswith("rm -f -- "):
                parts = shlex.split(cmd[len("rm -f -- ") :])
                for p in parts:
                    hp = self._host_path(p)
                    if hp.exists() or hp.is_symlink():
                        hp.unlink()
                return FakeCommandResult(0)

        return FakeCommandResult(0, "ok\n", "")


class FakeSandboxFiles:
    """In-memory FileService confined to /workspace (matching Codewire server behavior)."""

    def __init__(self, fs_root: Path) -> None:
        self._fs_root = fs_root
        (fs_root / "workspace").mkdir(parents=True, exist_ok=True)
        self.write_calls: list[tuple[str, bytes]] = []
        self.read_calls: list[str] = []
        self.remove_calls: list[str] = []

    def _resolve_workspace_path(self, remote_path: str) -> Path:
        norm = posixpath.normpath(remote_path)
        if norm != "/workspace" and not norm.startswith("/workspace/"):
            raise FakeCodewireError(
                403,
                f"path outside /workspace is refused: {remote_path}",
                reason="PATH_OUTSIDE_WORKSPACE",
            )
        return self._fs_root / norm.lstrip("/")

    def write(self, path: str, data: str | bytes) -> None:
        target = self._resolve_workspace_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        target.write_bytes(raw)
        self.write_calls.append((posixpath.normpath(path), raw))

    def read_bytes(self, path: str) -> bytes:
        target = self._resolve_workspace_path(path)
        if not target.is_file():
            raise FakeCodewireError(404, f"missing: {path}", reason="FILE_NOT_FOUND")
        self.read_calls.append(posixpath.normpath(path))
        return target.read_bytes()

    def remove(self, path: str, *, recursive: bool = True, force: bool = True) -> None:
        target = self._resolve_workspace_path(path)
        self.remove_calls.append(posixpath.normpath(path))
        if target.is_file() or target.is_symlink():
            target.unlink()
        elif not force and not target.exists():
            raise FakeCodewireError(404, f"missing: {path}", reason="FILE_NOT_FOUND")


class FakeSandbox:
    created_calls: list[dict[str, Any]] = []
    instances: list[FakeSandbox] = []
    next_delete_error: BaseException | None = None
    fs_base_dir: Path | None = None

    def __init__(self, sandbox_id: str, create_kwargs: dict[str, Any], fs_root: Path) -> None:
        self.id = sandbox_id
        self.create_kwargs = create_kwargs
        self.fs_root = fs_root
        self.commands = FakeSandboxCommands(self)
        self.files = FakeSandboxFiles(fs_root)
        self.deleted = False
        self.stopped = False
        self.closed = False
        self.snapshots: list[str | None] = []

    @classmethod
    def reset(cls, fs_base_dir: Path) -> None:
        cls.created_calls = []
        cls.instances = []
        cls.next_delete_error = None
        cls.fs_base_dir = fs_base_dir

    @classmethod
    def create(cls, **kwargs: Any) -> FakeSandbox:
        cls.created_calls.append(dict(kwargs))
        idx = len(cls.instances) + 1
        assert cls.fs_base_dir is not None
        fs_root = cls.fs_base_dir / f"sb_{idx}"
        fs_root.mkdir(parents=True, exist_ok=True)
        instance = cls(f"sb_{idx}", dict(kwargs), fs_root)
        cls.instances.append(instance)
        return instance

    def delete(self) -> None:
        if FakeSandbox.next_delete_error is not None:
            err = FakeSandbox.next_delete_error
            FakeSandbox.next_delete_error = None
            raise err
        self.deleted = True

    def stop(self) -> None:
        self.stopped = True

    def close(self) -> None:
        self.closed = True

    def snapshot(self, name: str | None = None) -> FakeSnapshot:
        self.snapshots.append(name)
        return FakeSnapshot(id="snap_1", name=name or "auto")


class ConfigTests(unittest.TestCase):
    def test_resolves_harbor_resources_and_no_internet_policy(self) -> None:
        task_cfg = FakeTaskEnvConfig(
            docker_image="ghcr.io/example/task:latest",
            cpus=2,
            memory_mb=4096,
            storage_mb=2500,
            allow_internet=False,
            env={"TASK_MODE": "eval"},
        )
        cfg = CodewireEnvironmentConfig.resolve(
            environment_name="Terminal_Bench Task",
            session_id="Trial#01",
            task_env_config=task_cfg,
            env={"EXTRA": "1"},
            labels={"suite": "tb2"},
            environ={},
        )
        self.assertEqual(cfg.image, "ghcr.io/example/task:latest")
        self.assertEqual(cfg.resources, {"cpu": 2, "memory_mib": 4096, "disk_gib": 10})
        self.assertEqual(cfg.network_policy, "locked")
        self.assertEqual(cfg.env, {"TASK_MODE": "eval", "EXTRA": "1"})
        self.assertEqual(cfg.name, "harbor-terminal-bench-task-trial-01")
        self.assertEqual(cfg.labels["integration"], "harbor")
        self.assertEqual(cfg.labels["harbor.environment"], "Terminal_Bench Task")
        self.assertEqual(cfg.labels["harbor.session_id"], "Trial#01")
        self.assertEqual(cfg.labels["suite"], "tb2")

    def test_network_mode_none_maps_to_custom_no_internet_policy(self) -> None:
        task_cfg = FakeTaskEnvConfig(docker_image="python:3.12-slim", network_mode="none")
        cfg = CodewireEnvironmentConfig.resolve(
            environment_name="task",
            session_id="s1",
            task_env_config=task_cfg,
            environ={"CODEWIRE_HARBOR_NO_INTERNET_POLICY": "eval-isolated"},
        )
        self.assertEqual(cfg.network_policy, "eval-isolated")

    def test_storage_above_minimum_rounds_up_to_whole_gib(self) -> None:
        task_cfg = FakeTaskEnvConfig(docker_image="python:3.12-slim", storage_mb=12000)
        cfg = CodewireEnvironmentConfig.resolve(
            environment_name="task",
            session_id="s1",
            task_env_config=task_cfg,
            environ={},
        )
        self.assertEqual(cfg.resources, {"disk_gib": 12})

    def test_rejects_conflicting_network_policy_when_internet_disabled(self) -> None:
        task_cfg = FakeTaskEnvConfig(docker_image="python:3.12-slim", allow_internet=False)
        with self.assertRaisesRegex(ValueError, "forbids internet access"):
            CodewireEnvironmentConfig.resolve(
                environment_name="task",
                session_id="s1",
                task_env_config=task_cfg,
                network_policy="open",
                environ={},
            )

        # Matching explicit policy or env override still enforces no-internet policy.
        cfg = CodewireEnvironmentConfig.resolve(
            environment_name="task",
            session_id="s1",
            task_env_config=task_cfg,
            environ={"CODEWIRE_HARBOR_NETWORK_POLICY": "open"},
        )
        self.assertEqual(cfg.network_policy, "locked")

    def test_resolves_task_workdir_and_validates_api_url(self) -> None:
        task_cfg = FakeTaskEnvConfig(docker_image="python:3.12-slim", workdir="/app")
        cfg = CodewireEnvironmentConfig.resolve(
            environment_name="task",
            session_id="s1",
            task_env_config=task_cfg,
            environ={"CODEWIRE_HARBOR_API_URL": "http://127.0.0.1:8080"},
        )
        self.assertEqual(cfg.working_directory, "/app")
        self.assertEqual(cfg.api_url, "http://127.0.0.1:8080")

        with self.assertRaisesRegex(ValueError, "Invalid api_url"):
            CodewireEnvironmentConfig.resolve(
                environment_name="task",
                session_id="s1",
                image="python:3.12-slim",
                api_url="http://example.com",
                environ={},
            )

    def test_rejects_both_preset_and_preset_id(self) -> None:
        with self.assertRaises(ValueError):
            CodewireEnvironmentConfig.resolve(
                environment_name="task",
                session_id="s1",
                preset="python",
                preset_id="preset_123",
                environ={},
            )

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
        cfg = CodewireEnvironmentConfig.resolve(
            environment_name="task",
            session_id="s1",
            image="python:3.12-slim",
            snapshot="snap_1",
            env={"A": "B"},
            resources={"cpu": 1, "memory_mib": 1024, "disk_gib": 5},
            network_policy="locked",
            timeout=600,
            api_url="https://codewire.sh",
            environ={},
        )
        emitted = set(cfg.to_sandbox_create_kwargs().keys())
        self.assertTrue(emitted.issubset(create_params), f"Unknown kwargs: {emitted - create_params}")


class HarborEnvironmentTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        FakeSandbox.reset(self.tmp_path / "fake_sandboxes")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_env(
        self,
        *,
        task_env_config: Any = None,
        **kwargs: Any,
    ) -> CodewireEnvironment:
        if task_env_config is None and not any(
            k in kwargs for k in ("image", "preset", "preset_id", "snapshot")
        ):
            task_env_config = FakeTaskEnvConfig(docker_image="python:3.12-slim")
        return CodewireEnvironment(
            environment_dir=self.tmp_path,
            environment_name="demo-task",
            session_id="trial-1",
            trial_paths=None,
            task_env_config=task_env_config,
            sandbox_cls=FakeSandbox,
            **kwargs,
        )

    def test_validation_rejects_missing_source(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "requires one of"):
                CodewireEnvironment(
                    environment_dir=self.tmp_path,
                    environment_name="demo",
                    session_id="s1",
                    trial_paths=None,
                    task_env_config=FakeTaskEnvConfig(),
                    sandbox_cls=FakeSandbox,
                )

    def test_validation_explains_local_dockerfile_requirement(self) -> None:
        (self.tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "Dockerfile"):
                CodewireEnvironment(
                    environment_dir=self.tmp_path,
                    environment_name="demo",
                    session_id="s1",
                    trial_paths=None,
                    task_env_config=FakeTaskEnvConfig(),
                    sandbox_cls=FakeSandbox,
                )

    def test_static_metadata_and_capabilities(self) -> None:
        env = self._make_env()
        self.assertEqual(CodewireEnvironment.type(), "codewire")
        self.assertFalse(env.is_mounted)
        self.assertFalse(env.supports_mounts)
        self.assertTrue(env.capabilities.disable_internet)
        self.assertFalse(env.capabilities.gpus)

    async def test_lifecycle_start_exec_snapshot_stop_delete(self) -> None:
        env = self._make_env(snapshot="snap_warm_01")
        self.assertIsNone(env.sandbox_id)

        await env.start(force_build=True)
        self.assertEqual(env.sandbox_id, "sb_1")
        self.assertEqual(len(FakeSandbox.created_calls), 1)
        self.assertEqual(FakeSandbox.created_calls[0]["snapshot"], "snap_warm_01")

        # Calling start() twice is idempotent.
        await env.start()
        self.assertEqual(len(FakeSandbox.created_calls), 1)

        sandbox = FakeSandbox.instances[0]
        sandbox.commands.next_result = FakeCommandResult(0, "hello\n", "")
        result = await env.exec("echo hello", cwd="/workspace", env={"FOO": "bar"}, timeout_sec=15)
        self.assertIsInstance(result, ExecResult)
        self.assertEqual(result.return_code, 0)
        self.assertEqual(result.stdout, "hello\n")
        self.assertEqual(result.stderr, "")
        self.assertEqual(
            sandbox.commands.calls[0],
            {
                "cmd": "echo hello",
                "cwd": "/workspace",
                "env": {"FOO": "bar"},
                "timeout": 15,
                "user": "root",
            },
        )

        snap = await env.snapshot("checkpoint-1")
        self.assertEqual(snap.name, "checkpoint-1")

        await env.stop(delete=True)
        self.assertTrue(sandbox.deleted)
        self.assertTrue(sandbox.closed)
        self.assertIsNone(env.sandbox_id)

        # Idempotent stop after deletion.
        await env.stop(delete=True)

    async def test_stop_without_delete_stops_sandbox(self) -> None:
        env = self._make_env()
        await env.start()
        sandbox = FakeSandbox.instances[0]

        await env.stop(delete=False)
        self.assertTrue(sandbox.stopped)
        self.assertFalse(sandbox.deleted)
        self.assertTrue(sandbox.closed)

    async def test_stop_delete_ignores_404_and_409_destroying(self) -> None:
        for status in (404, 409):
            env = self._make_env()
            await env.start()
            sandbox = FakeSandbox.instances[-1]
            FakeSandbox.next_delete_error = FakeCodewireError(status, "already gone or destroying")

            await env.stop(delete=True)
            self.assertTrue(sandbox.closed)

    async def test_stop_delete_reraises_500_and_closes(self) -> None:
        env = self._make_env()
        await env.start()
        sandbox = FakeSandbox.instances[0]
        FakeSandbox.next_delete_error = FakeCodewireError(500, "internal error")

        with self.assertRaises(FakeCodewireError):
            await env.stop(delete=True)
        self.assertTrue(sandbox.closed)

    async def test_exec_requires_running_sandbox_and_maps_timeouts(self) -> None:
        env = self._make_env()
        with self.assertRaises(RuntimeError):
            await env.exec("ls")

        await env.start()
        sandbox = FakeSandbox.instances[0]
        sandbox.commands.next_error = FakeCodewireError(504, "deadline exceeded", reason="TIMEOUT")
        with self.assertRaises(TimeoutError):
            await env.exec("sleep 999", timeout_sec=1)

    async def test_exec_wraps_non_root_user_and_passes_root_to_sdk(self) -> None:
        env = self._make_env()
        await env.start()
        sandbox = FakeSandbox.instances[0]

        await env.exec("whoami", user="codewire")
        call = sandbox.commands.calls[-1]
        self.assertEqual(call["user"], "root")
        self.assertEqual(call["cmd"][:2], ["/bin/sh", "-c"])
        self.assertIn("exec su codewire -s", call["cmd"][2])

        await env.exec(["echo", "hi"], user=1000)
        call_uid = sandbox.commands.calls[-1]
        self.assertEqual(call_uid["user"], "root")
        self.assertIn("getent passwd 1000", call_uid["cmd"][2])
        self.assertIn("echo hi", call_uid["cmd"][2])

    async def test_start_cancellation_cleans_up_created_sandbox(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        class SlowFakeSandbox(FakeSandbox):
            @classmethod
            def create(cls, **kwargs: Any) -> FakeSandbox:
                entered.set()
                release.wait(timeout=5)
                return super().create(**kwargs)

        env = CodewireEnvironment(
            environment_dir=self.tmp_path,
            environment_name="demo-task",
            session_id="trial-cancel",
            trial_paths=None,
            task_env_config=FakeTaskEnvConfig(docker_image="python:3.12-slim"),
            sandbox_cls=SlowFakeSandbox,
        )
        task = asyncio.create_task(env.start())
        await asyncio.to_thread(entered.wait, 5)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        release.set()

        # Wait for the worker thread cleanup to finish deleting and closing.
        for _ in range(500):
            if (
                FakeSandbox.instances
                and FakeSandbox.instances[0].deleted
                and FakeSandbox.instances[0].closed
            ):
                break
            await asyncio.sleep(0.01)

        self.assertEqual(len(FakeSandbox.instances), 1)
        self.assertTrue(FakeSandbox.instances[0].deleted)
        self.assertTrue(FakeSandbox.instances[0].closed)
        self.assertIsNone(env.sandbox_id)

    async def test_upload_and_download_single_file_inside_and_outside_workspace(self) -> None:
        env = self._make_env()
        await env.start()
        sandbox = FakeSandbox.instances[0]

        # Inside /workspace uses direct FileService RPC without exec.
        src = self.tmp_path / "input.txt"
        src.write_bytes(b"payload-bytes")
        await env.upload_file(src, "/workspace/data/input.txt")
        self.assertEqual(len(sandbox.commands.calls), 0)
        self.assertEqual(
            (sandbox.fs_root / "workspace" / "data" / "input.txt").read_bytes(),
            b"payload-bytes",
        )

        dst = self.tmp_path / "nested" / "output.txt"
        await env.download_file("/workspace/data/input.txt", dst)
        self.assertEqual(dst.read_bytes(), b"payload-bytes")
        self.assertEqual(len(sandbox.commands.calls), 0)

        # Outside /workspace (/tmp and /logs/verifier) stages via /workspace + exec.
        probe_src = self.tmp_path / "probe.txt"
        probe_src.write_bytes(b"outside-ws")
        await env.upload_file(probe_src, "/tmp/probe.txt")
        self.assertEqual((sandbox.fs_root / "tmp" / "probe.txt").read_bytes(), b"outside-ws")

        reward_file = sandbox.fs_root / "logs" / "verifier" / "reward.txt"
        reward_file.parent.mkdir(parents=True, exist_ok=True)
        reward_file.write_bytes(b"1\n")
        reward_dst = self.tmp_path / "dl" / "reward.txt"
        await env.download_file("/logs/verifier/reward.txt", reward_dst)
        self.assertEqual(reward_dst.read_bytes(), b"1\n")
        self.assertTrue(all(call["user"] == "root" for call in sandbox.commands.calls))
        self.assertIn("chmod 0644 --", sandbox.commands.calls[-1]["cmd"])

        leftover = list((sandbox.fs_root / "workspace").glob(".harbor-transfer-*"))
        self.assertEqual(leftover, [])

    async def test_upload_dir_preserves_permissions_supports_non_workspace_and_blocks_symlink_escape(self) -> None:
        env = self._make_env()
        await env.start()
        sandbox = FakeSandbox.instances[0]

        src_dir = self.tmp_path / "upload_src"
        (src_dir / "a").mkdir(parents=True)
        (src_dir / "empty_sub").mkdir(parents=True)
        (src_dir / "a" / "one.txt").write_bytes(b"111")
        script = src_dir / "test.sh"
        script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        script.chmod(0o755)

        # Upload into /tests (outside /workspace) and /workspace/task.
        await env.upload_dir(src_dir, "/tests")
        remote_script = sandbox.fs_root / "tests" / "test.sh"
        self.assertTrue(remote_script.is_file())
        self.assertTrue(bool(remote_script.stat().st_mode & stat.S_IXUSR))
        self.assertEqual((sandbox.fs_root / "tests" / "a" / "one.txt").read_bytes(), b"111")
        self.assertTrue((sandbox.fs_root / "tests" / "empty_sub").is_dir())

        await env.upload_dir(src_dir, "/workspace/task")
        self.assertEqual((sandbox.fs_root / "workspace" / "task" / "a" / "one.txt").read_bytes(), b"111")

        # Escaping symlink is refused.
        outside = self.tmp_path / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        (src_dir / "escape.txt").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symlink escaping"):
            await env.upload_dir(src_dir, "/tests")

        leftover = list((sandbox.fs_root / "workspace").glob(".harbor-transfer-*"))
        self.assertEqual(leftover, [])

    async def test_download_dir_recursively_copies_non_workspace_and_blocks_traversal(self) -> None:
        env = self._make_env()
        await env.start()
        sandbox = FakeSandbox.instances[0]

        remote_out = sandbox.fs_root / "logs" / "verifier"
        (remote_out / "sub").mkdir(parents=True)
        (remote_out / "reward.txt").write_bytes(b"1\n")
        (remote_out / "sub" / "details.json").write_bytes(b'{"ok":true}')

        dst = self.tmp_path / "downloaded"
        await env.download_dir("/logs/verifier", dst)
        self.assertEqual((dst / "reward.txt").read_bytes(), b"1\n")
        self.assertEqual((dst / "sub" / "details.json").read_bytes(), b'{"ok":true}')

        # Malicious tar archive attempting directory traversal is refused by filter="data".
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            evil = tarfile.TarInfo(name="../pwned.txt")
            evil_data = b"bad"
            evil.size = len(evil_data)
            tf.addfile(evil, io.BytesIO(evil_data))

            good = tarfile.TarInfo(name="safe.txt")
            good_data = b"ok"
            good.size = len(good_data)
            tf.addfile(good, io.BytesIO(good_data))
        malicious_bytes = buf.getvalue()

        def _fake_pack(cmd: Any, **kwargs: Any) -> FakeCommandResult:
            tar_part = cmd.split(" && ", 1)[0]
            tokens = shlex.split(tar_part[len("tar -czf ") :])
            sandbox.files.write(tokens[0], malicious_bytes)
            return FakeCommandResult(0)

        sandbox.commands.run = _fake_pack  # type: ignore[method-assign]
        safe_dst = self.tmp_path / "safe_container" / "out"
        await env.download_dir("/logs/verifier", safe_dst)
        self.assertEqual((safe_dst / "safe.txt").read_bytes(), b"ok")
        self.assertFalse((self.tmp_path / "safe_container" / "pwned.txt").exists())

        leftover = list((sandbox.fs_root / "workspace").glob(".harbor-transfer-*"))
        self.assertEqual(leftover, [])

    async def test_concurrent_trials_run_in_parallel(self) -> None:
        envs = [
            self._make_env(
                task_env_config=FakeTaskEnvConfig(docker_image="python:3.12-slim"),
                name=f"trial-{i}",
            )
            for i in range(8)
        ]
        await asyncio.gather(*(e.start() for e in envs))
        self.assertEqual(len(FakeSandbox.instances), 8)
        results = await asyncio.gather(*(e.exec("echo ok") for e in envs))
        self.assertTrue(all(r.return_code == 0 for r in results))
        await asyncio.gather(*(e.stop(delete=True) for e in envs))
        self.assertTrue(all(sb.deleted and sb.closed for sb in FakeSandbox.instances))


class RealHarborCompatTests(unittest.TestCase):
    def test_subclasses_real_harbor_base_environment_when_installed(self) -> None:
        harbor_mod = types.ModuleType("harbor")
        harbor_envs = types.ModuleType("harbor.environments")
        harbor_base = types.ModuleType("harbor.environments.base")
        harbor_caps = types.ModuleType("harbor.environments.capabilities")

        @dataclass
        class StubExecResult:
            stdout: str | None = None
            stderr: str | None = None
            return_code: int = 0

        @dataclass(frozen=True)
        class StubCapabilities:
            gpus: bool = False
            tpus: bool = False
            disable_internet: bool = True

        class StubBaseEnvironment:
            def __init__(self, environment_dir, environment_name, session_id, trial_paths, task_env_config, logger=None, **kwargs):
                self.environment_dir = environment_dir
                self.environment_name = environment_name
                self.session_id = session_id
                self.trial_paths = trial_paths
                self.task_env_config = task_env_config
                self.logger = logger
                self._validate_definition()

        harbor_base.BaseEnvironment = StubBaseEnvironment
        harbor_base.ExecResult = StubExecResult
        harbor_caps.EnvironmentCapabilities = StubCapabilities

        fake_modules = {
            "harbor": harbor_mod,
            "harbor.environments": harbor_envs,
            "harbor.environments.base": harbor_base,
            "harbor.environments.capabilities": harbor_caps,
        }
        with mock.patch.dict(sys.modules, fake_modules):
            import codewire_harbor._compat as compat
            import codewire_harbor.environment as env_mod

            importlib.reload(compat)
            importlib.reload(env_mod)
            try:
                self.assertTrue(compat.HARBOR_INSTALLED)
                self.assertTrue(issubclass(env_mod.CodewireEnvironment, StubBaseEnvironment))
                self.assertIs(compat.ExecResult, StubExecResult)
                self.assertIs(compat.EnvironmentCapabilities, StubCapabilities)
            finally:
                pass

        import codewire_harbor._compat as compat
        import codewire_harbor.environment as env_mod

        importlib.reload(compat)
        importlib.reload(env_mod)


if __name__ == "__main__":
    unittest.main()
