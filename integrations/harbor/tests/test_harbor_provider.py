"""Mocked unit tests for the Harbor Codewire sandbox environment provider."""

from __future__ import annotations

import ast
import asyncio
import importlib
import os
import posixpath
import sys
import tempfile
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
    stdout: str
    stderr: str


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
    env: dict[str, str] | None = None


class FakeSandboxCommands:
    def __init__(self, sandbox: FakeSandbox) -> None:
        self._sandbox = sandbox
        self.calls: list[dict[str, Any]] = []
        self.next_result: FakeCommandResult = FakeCommandResult(0, "ok\n", "")
        self.next_error: BaseException | None = None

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
        return self.next_result


class FakeSandboxFiles:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.dirs: set[str] = {"/", "/workspace"}
        self.symlinks: set[str] = set()
        self.write_many_calls: list[list[tuple[str, bytes]]] = []
        self.write_calls: list[tuple[str, bytes]] = []
        self.extra_list_entries: dict[str, list[dict[str, Any]]] = {}

    def make_dir(self, path: str) -> None:
        norm = posixpath.normpath(path)
        self.dirs.add(norm)
        parent = posixpath.dirname(norm)
        while parent and parent not in self.dirs:
            self.dirs.add(parent)
            parent = posixpath.dirname(parent)

    def write(self, path: str, data: str | bytes) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        norm = posixpath.normpath(path)
        self.make_dir(posixpath.dirname(norm))
        self.files[norm] = raw
        self.write_calls.append((norm, raw))

    def write_many(self, pairs: list[tuple[str, bytes]]) -> list[dict[str, Any]]:
        self.write_many_calls.append(list(pairs))
        out = []
        for path, data in pairs:
            norm = posixpath.normpath(path)
            self.make_dir(posixpath.dirname(norm))
            self.files[norm] = bytes(data)
            out.append({"path": norm, "size": len(data)})
        return out

    def read_bytes(self, path: str) -> bytes:
        norm = posixpath.normpath(path)
        if norm not in self.files:
            raise FakeCodewireError(404, f"missing: {norm}", reason="FILE_NOT_FOUND")
        return self.files[norm]

    def list(self, path: str = "/") -> list[dict[str, Any]]:
        norm = posixpath.normpath(path)
        if norm in self.extra_list_entries:
            return list(self.extra_list_entries[norm])
        entries: dict[str, dict[str, Any]] = {}
        prefix = "/" if norm == "/" else norm + "/"
        for d in sorted(self.dirs):
            if d.startswith(prefix) and d != norm:
                rest = d[len(prefix) :]
                child = rest.split("/", 1)[0]
                if child and child not in entries:
                    entries[child] = {
                        "name": child,
                        "size": 0,
                        "is_dir": True,
                        "is_symlink": False,
                    }
        for f, content in sorted(self.files.items()):
            if f.startswith(prefix):
                rest = f[len(prefix) :]
                if "/" not in rest:
                    entries[rest] = {
                        "name": rest,
                        "size": len(content),
                        "is_dir": False,
                        "is_symlink": f in self.symlinks,
                    }
        return list(entries.values())


class FakeSandbox:
    created_calls: list[dict[str, Any]] = []
    instances: list[FakeSandbox] = []
    next_delete_error: BaseException | None = None

    def __init__(self, sandbox_id: str, create_kwargs: dict[str, Any]) -> None:
        self.id = sandbox_id
        self.create_kwargs = create_kwargs
        self.commands = FakeSandboxCommands(self)
        self.files = FakeSandboxFiles()
        self.deleted = False
        self.stopped = False
        self.closed = False
        self.snapshots: list[str | None] = []

    @classmethod
    def reset(cls) -> None:
        cls.created_calls = []
        cls.instances = []
        cls.next_delete_error = None

    @classmethod
    def create(cls, **kwargs: Any) -> FakeSandbox:
        cls.created_calls.append(dict(kwargs))
        instance = cls(f"sb_{len(cls.instances) + 1}", dict(kwargs))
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
        self.assertEqual(cfg.resources, {"cpu": 2, "memory_mib": 4096, "disk_gib": 3})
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
        FakeSandbox.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)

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
            {"cmd": "echo hello", "cwd": "/workspace", "env": {"FOO": "bar"}, "timeout": 15},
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

    async def test_stop_delete_ignores_not_found(self) -> None:
        env = self._make_env()
        await env.start()
        sandbox = FakeSandbox.instances[0]
        FakeSandbox.next_delete_error = FakeCodewireError(404, "already gone")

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

    async def test_upload_and_download_single_file(self) -> None:
        env = self._make_env()
        await env.start()
        src = self.tmp_path / "input.txt"
        src.write_bytes(b"payload-bytes")

        await env.upload_file(src, "/workspace/data/input.txt")
        self.assertEqual(FakeSandbox.instances[0].files.files["/workspace/data/input.txt"], b"payload-bytes")

        dst = self.tmp_path / "nested" / "output.txt"
        await env.download_file("/workspace/data/input.txt", dst)
        self.assertEqual(dst.read_bytes(), b"payload-bytes")

    async def test_upload_dir_batches_files_creates_empty_dirs_and_blocks_symlink_escape(self) -> None:
        env = self._make_env()
        await env.start()
        src_dir = self.tmp_path / "upload_src"
        (src_dir / "a").mkdir(parents=True)
        (src_dir / "empty_sub").mkdir(parents=True)
        (src_dir / "a" / "one.txt").write_bytes(b"111")
        (src_dir / "root.txt").write_bytes(b"000")

        await env.upload_dir(src_dir, "/workspace/task")
        files = FakeSandbox.instances[0].files
        self.assertEqual(len(files.write_many_calls), 1)
        self.assertEqual(files.files["/workspace/task/a/one.txt"], b"111")
        self.assertEqual(files.files["/workspace/task/root.txt"], b"000")
        self.assertIn("/workspace/task/empty_sub", files.dirs)

        # Escaping symlink is refused.
        outside = self.tmp_path / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        (src_dir / "escape.txt").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symlink escaping"):
            await env.upload_dir(src_dir, "/workspace/task")

    async def test_download_dir_recursively_copies_and_blocks_traversal(self) -> None:
        env = self._make_env()
        await env.start()
        files = FakeSandbox.instances[0].files
        files.write("/workspace/out/a.txt", b"alpha")
        files.write("/workspace/out/sub/b.txt", b"beta")
        files.write("/workspace/out/link.txt", b"ignored")
        files.symlinks.add("/workspace/out/link.txt")

        dst = self.tmp_path / "downloaded"
        await env.download_dir("/workspace/out", dst)
        self.assertEqual((dst / "a.txt").read_bytes(), b"alpha")
        self.assertEqual((dst / "sub" / "b.txt").read_bytes(), b"beta")
        self.assertFalse((dst / "link.txt").exists())

        # Malicious remote entry name attempting directory traversal is refused.
        files.extra_list_entries["/workspace/evil"] = [
            {"name": "../pwned.txt", "size": 3, "is_dir": False, "is_symlink": False}
        ]
        with self.assertRaisesRegex(ValueError, "Unsafe remote entry name"):
            await env.download_dir("/workspace/evil", self.tmp_path / "safe_dst")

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
                # Restore fallback modules after removing injected stub harbor package.
                pass

        import codewire_harbor._compat as compat
        import codewire_harbor.environment as env_mod

        importlib.reload(compat)
        importlib.reload(env_mod)


if __name__ == "__main__":
    unittest.main()
