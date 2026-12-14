"""Mocked unit tests for the UK AISI Inspect AI Codewire sandbox provider."""

from __future__ import annotations

import ast
import base64
import importlib
import json
import os
import posixpath
import sys
import tempfile
import tomllib
import types
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

import inspect_codewire._compat as compat
from inspect_codewire import (
    CodewireSandboxConfig,
    CodewireSandboxEnvironment,
    CodewireServiceConfig,
)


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


class FakeSandboxCommands:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.next_result = FakeCommandResult(0, "ok\n", "")
        self.next_error: BaseException | None = None

    def run(
        self,
        cmd: Any,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        stdin: str | bytes | None = None,
        **kwargs: Any,
    ) -> FakeCommandResult:
        self.calls.append(
            {
                "cmd": cmd,
                "cwd": cwd,
                "env": env,
                "timeout": timeout,
                "stdin": stdin,
                **kwargs,
            }
        )
        if self.next_error is not None:
            err = self.next_error
            self.next_error = None
            raise err
        return self.next_result


class FakeSandboxFiles:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.dirs: set[str] = {"/", "/workspace"}
        self.stat_override: dict[str, dict[str, Any]] = {}
        self.next_error: BaseException | None = None

    def stat(self, path: str) -> dict[str, Any]:
        if self.next_error is not None:
            err = self.next_error
            self.next_error = None
            raise err
        norm = posixpath.normpath(path)
        if norm in self.stat_override:
            return dict(self.stat_override[norm])
        if norm in self.dirs:
            return {"name": posixpath.basename(norm) or "/", "size": 0, "is_dir": True, "is_symlink": False}
        if norm in self.files:
            return {
                "name": posixpath.basename(norm),
                "size": len(self.files[norm]),
                "is_dir": False,
                "is_symlink": False,
            }
        raise FakeCodewireError(404, f"missing: {norm}", reason="FILE_NOT_FOUND")

    def write(self, path: str, data: str | bytes) -> None:
        if self.next_error is not None:
            err = self.next_error
            self.next_error = None
            raise err
        norm = posixpath.normpath(path)
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        self.dirs.add(posixpath.dirname(norm))
        self.files[norm] = raw

    def read_bytes(self, path: str) -> bytes:
        norm = posixpath.normpath(path)
        if norm not in self.files:
            raise FakeCodewireError(404, f"missing: {norm}", reason="FILE_NOT_FOUND")
        return self.files[norm]


class FakeSandbox:
    created_calls: list[dict[str, Any]] = []
    instances: dict[str, FakeSandbox] = {}
    fail_on_service: str | None = None
    fail_delete_ids: set[str] = set()
    delete_errors: dict[str, BaseException] = {}

    def __init__(self, sandbox_id: str, create_kwargs: dict[str, Any]) -> None:
        self.id = sandbox_id
        self.create_kwargs = create_kwargs
        self.labels = dict(create_kwargs.get("labels", {}))
        self.commands = FakeSandboxCommands()
        self.files = FakeSandboxFiles()
        self.deleted = False
        self.closed = False
        self.snapshots: list[str | None] = []

    @classmethod
    def reset(cls) -> None:
        cls.created_calls = []
        cls.instances = {}
        cls.fail_on_service = None
        cls.fail_delete_ids = set()
        cls.delete_errors = {}

    @classmethod
    def create(cls, **kwargs: Any) -> FakeSandbox:
        cls.created_calls.append(dict(kwargs))
        service = kwargs.get("labels", {}).get("inspect.service")
        if cls.fail_on_service and service == cls.fail_on_service:
            raise RuntimeError(f"boom creating {service}")
        sandbox_id = f"sb_{len(cls.instances) + 1}"
        sb = cls(sandbox_id, dict(kwargs))
        cls.instances[sandbox_id] = sb
        return sb

    @classmethod
    def get(cls, sandbox_id: str) -> FakeSandbox:
        if sandbox_id not in cls.instances:
            raise FakeCodewireError(404, f"no sandbox {sandbox_id}")
        return cls.instances[sandbox_id]

    @classmethod
    def list(cls, *, labels: dict[str, str] | None = None, **kwargs: Any) -> list[FakeSandbox]:
        out = []
        for sb in cls.instances.values():
            if sb.deleted:
                continue
            if labels and any(sb.labels.get(k) != v for k, v in labels.items()):
                continue
            out.append(sb)
        return out

    def delete(self) -> None:
        if self.id in FakeSandbox.delete_errors:
            raise FakeSandbox.delete_errors[self.id]
        if self.id in FakeSandbox.fail_delete_ids:
            raise RuntimeError(f"delete failed for {self.id}")
        self.deleted = True

    def close(self) -> None:
        self.closed = True

    def snapshot(self, name: str | None = None) -> FakeSnapshot:
        self.snapshots.append(name)
        return FakeSnapshot(id="snap_1", name=name or "auto")


class ConfigAndRegistryTests(unittest.TestCase):
    def test_pyproject_declares_inspect_ai_entry_point(self) -> None:
        pyproject_path = Path(__file__).resolve().parents[1] / "pyproject.toml"
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        entry_points = data["project"]["entry-points"]["inspect_ai"]
        self.assertEqual(entry_points["codewire"], "inspect_codewire._registry")

    def test_registry_module_registers_codewire_provider(self) -> None:
        import inspect_codewire._registry  # noqa: F401

        self.assertEqual(compat._FALLBACK_REGISTRY.get("codewire"), CodewireSandboxEnvironment)

    def test_config_from_json_and_yaml_and_metadata_interpolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "codewire-sandbox.json"
            json_path.write_text(
                json.dumps(
                    {
                        "services": {
                            "helper": {"snapshot": "snap_{suite}"},
                            "default": {
                                "image": "ghcr.io/example/{image_tag}",
                                "network_policy": "locked",
                                "env": {"EVAL_ID": "{sample_id}", "RAW": "${KEEP_SHELL}"},
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            cfg = CodewireSandboxConfig.from_input(json_path, environ={})
            # "default" is always ordered first.
            self.assertEqual(list(cfg.services.keys()), ["default", "helper"])
            rendered_default = cfg.services["default"].render_metadata(
                {"image_tag": "py312", "sample_id": "s-42"}
            )
            self.assertEqual(rendered_default.image, "ghcr.io/example/py312")
            self.assertEqual(rendered_default.env["EVAL_ID"], "s-42")
            self.assertEqual(rendered_default.env["RAW"], "${KEEP_SHELL}")

            yaml_path = Path(tmp) / "codewire-sandbox.yaml"
            yaml_path.write_text("image: python:3.12-slim\nnetwork_policy: web\n", encoding="utf-8")
            try:
                import yaml  # noqa: F401
            except ImportError:
                pass
            else:
                yaml_cfg = CodewireSandboxConfig.from_input(yaml_path, environ={})
                self.assertEqual(yaml_cfg.services["default"].image, "python:3.12-slim")
                self.assertEqual(yaml_cfg.services["default"].network_policy, "web")

    def test_config_deserialize_roundtrip(self) -> None:
        original = CodewireSandboxConfig.single(
            image="python:3.12-slim",
            network_policy="locked",
            resources={"cpu": 2, "memory_mib": 2048},
        )
        restored = CodewireSandboxEnvironment.config_deserialize(original.to_dict())
        self.assertEqual(restored.services["default"].image, "python:3.12-slim")
        self.assertEqual(restored.services["default"].network_policy, "locked")
        self.assertEqual(restored.services["default"].resources, {"cpu": 2, "memory_mib": 2048})
        self.assertEqual(original.model_dump(), original.to_dict())
        self.assertEqual(
            CodewireSandboxEnvironment.config_deserialize(original.model_dump()),
            restored,
        )

    def test_config_is_hashable_for_inspect_spec_deduplication(self) -> None:
        cfg_a = CodewireSandboxConfig.single(
            image="python:3.12-slim",
            env={"B": "2", "A": "1"},
            labels={"team": "safety"},
            resources={"cpu": 2, "memory_mib": 4096},
        )
        cfg_b = CodewireSandboxConfig.single(
            image="python:3.12-slim",
            env={"A": "1", "B": "2"},
            labels={"team": "safety"},
            resources={"memory_mib": 4096, "cpu": 2},
        )
        self.assertEqual(cfg_a, cfg_b)
        self.assertEqual(hash(cfg_a), hash(cfg_b))
        self.assertEqual(len({cfg_a, cfg_b}), 1)
        self.assertEqual(
            hash(cfg_a.services["default"]),
            hash(cfg_b.services["default"]),
        )

    def test_default_concurrency_reads_env_override(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(CodewireSandboxEnvironment.default_concurrency(), 16)
        with mock.patch.dict(os.environ, {"CODEWIRE_INSPECT_CONCURRENCY": "32"}, clear=True):
            self.assertEqual(CodewireSandboxEnvironment.default_concurrency(), 32)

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
        svc = CodewireServiceConfig(
            image="python:3.12-slim",
            snapshot="snap_1",
            env={"K": "V"},
            resources={"cpu": 2, "memory_mib": 2048, "disk_gib": 10},
            network_policy="locked",
            timeout=900,
            api_url="https://codewire.sh",
        )
        emitted = set(
            svc.to_sandbox_create_kwargs(
                task_name="coding_eval",
                service_name="default",
                sample_suffix="abc12345",
            ).keys()
        )
        self.assertTrue(emitted.issubset(create_params), f"Unknown kwargs: {emitted - create_params}")


class InspectSandboxLifecycleAndOpsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        FakeSandbox.reset()
        self._prev_cls = CodewireSandboxEnvironment._sandbox_cls
        CodewireSandboxEnvironment._sandbox_cls = FakeSandbox

    def tearDown(self) -> None:
        CodewireSandboxEnvironment._sandbox_cls = self._prev_cls

    async def test_sample_init_multi_service_and_cleanup(self) -> None:
        cfg = CodewireSandboxConfig(
            services={
                "db": CodewireServiceConfig(image="postgres:16"),
                "default": CodewireServiceConfig(image="python:{py_ver}", network_policy="locked"),
            }
        )
        envs = await CodewireSandboxEnvironment.sample_init(
            task_name="swe_bench",
            config=cfg,
            metadata={"py_ver": "3.12-slim"},
        )
        self.assertEqual(list(envs.keys()), ["default", "db"])
        default_env = envs["default"]
        self.assertIsInstance(default_env, CodewireSandboxEnvironment)
        assert isinstance(default_env, CodewireSandboxEnvironment)
        self.assertEqual(default_env.sandbox.create_kwargs["image"], "python:3.12-slim")
        self.assertEqual(default_env.sandbox.create_kwargs["network_policy"], "locked")
        self.assertEqual(default_env.sandbox.labels["inspect.provider"], "codewire")

        conn = await default_env.connection()
        self.assertEqual(conn.type, "codewire")
        self.assertEqual(conn.command, f"cw shell {default_env.sandbox_id}")

        snap = await default_env.snapshot("before-agent")
        self.assertEqual(snap.name, "before-agent")

        await CodewireSandboxEnvironment.sample_cleanup(
            task_name="swe_bench",
            config=cfg,
            environments=envs,
            interrupted=False,
        )
        self.assertTrue(all(sb.deleted and sb.closed for sb in FakeSandbox.instances.values()))

    async def test_sample_init_rolls_back_created_services_on_partial_failure(self) -> None:
        FakeSandbox.fail_on_service = "helper"
        cfg = CodewireSandboxConfig(
            services={
                "default": CodewireServiceConfig(image="python:3.12-slim"),
                "helper": CodewireServiceConfig(image="redis:7"),
            }
        )
        with self.assertRaisesRegex(RuntimeError, "boom creating helper"):
            await CodewireSandboxEnvironment.sample_init("task", cfg, {})

        # The default sandbox created before helper failed must be cleaned up.
        self.assertEqual(len(FakeSandbox.instances), 1)
        leaked = next(iter(FakeSandbox.instances.values()))
        self.assertTrue(leaked.deleted)
        self.assertTrue(leaked.closed)

    async def test_cli_cleanup_by_id_and_by_label(self) -> None:
        envs = await CodewireSandboxEnvironment.sample_init(
            "t1",
            CodewireSandboxConfig.single(image="python:3.12-slim"),
            {},
        )
        sb1 = envs["default"].sandbox  # type: ignore[attr-defined]
        envs2 = await CodewireSandboxEnvironment.sample_init(
            "t2",
            CodewireSandboxConfig.single(image="python:3.12-slim"),
            {},
        )
        sb2 = envs2["default"].sandbox  # type: ignore[attr-defined]

        # Non-inspect sandbox must not be touched by label-based cli_cleanup.
        other = FakeSandbox.create(name="unrelated", labels={"integration": "other"})

        await CodewireSandboxEnvironment.cli_cleanup(sb1.id)
        self.assertTrue(sb1.deleted)
        self.assertFalse(sb2.deleted)

        await CodewireSandboxEnvironment.cli_cleanup(None)
        self.assertTrue(sb2.deleted)
        self.assertFalse(other.deleted)

    async def test_exec_cwd_user_stdin_nonzero_timeout_and_output_limit(self) -> None:
        envs = await CodewireSandboxEnvironment.sample_init(
            "eval",
            CodewireSandboxConfig.single(image="python:3.12-slim", working_directory="/workspace"),
            {},
        )
        env = envs["default"]
        assert isinstance(env, CodewireSandboxEnvironment)

        env.sandbox.commands.next_result = FakeCommandResult(0, "hello\n", "")
        res = await env.exec(
            ["python3", "-c", "print('hello')"],
            input="stdin-data",
            cwd="sub/dir",
            env={"A": "1"},
            user="agent",
            timeout=30,
        )
        self.assertTrue(res.success)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, "hello\n")

        call = env.sandbox.commands.calls[0]
        self.assertEqual(call["cwd"], "/workspace/sub/dir")
        self.assertEqual(call["stdin"], "stdin-data")
        self.assertEqual(call["env"], {"A": "1"})
        self.assertEqual(call["timeout"], 30)
        self.assertEqual(call["cmd"][:5], ["su", "-s", "/bin/sh", "agent", "-c"])
        self.assertIn("python3", call["cmd"][5])

        # Flag injection in user name is rejected.
        with self.assertRaises(ValueError):
            await env.exec(["id"], user="-root")

        # Non-zero exit code returns success=False without raising.
        env.sandbox.commands.next_result = FakeCommandResult(2, "", "failed")
        failed = await env.exec(["false"])
        self.assertFalse(failed.success)
        self.assertEqual(failed.returncode, 2)
        self.assertEqual(failed.stderr, "failed")

        # Timeout translates to builtin TimeoutError.
        env.sandbox.commands.next_error = FakeCodewireError(504, "timed out", reason="TIMEOUT")
        with self.assertRaises(TimeoutError):
            await env.exec(["sleep", "99"], timeout=1)

        # Output exceeding MAX_EXEC_OUTPUT_SIZE raises OutputLimitExceededError.
        with mock.patch.object(compat.SandboxEnvironmentLimits, "MAX_EXEC_OUTPUT_SIZE", 10):
            env.sandbox.commands.next_result = FakeCommandResult(0, "x" * 20, "")
            with self.assertRaises(compat.OutputLimitExceededError) as ctx:
                await env.exec(["cat", "big"])
            self.assertEqual(len(ctx.exception.truncated_output or ""), 10)

    async def test_write_and_read_file_semantics_and_errors(self) -> None:
        envs = await CodewireSandboxEnvironment.sample_init(
            "eval",
            CodewireSandboxConfig.single(image="python:3.12-slim", working_directory="/workspace"),
            {},
        )
        env = envs["default"]
        assert isinstance(env, CodewireSandboxEnvironment)

        await env.write_file("notes/hello.txt", "hello world")
        self.assertEqual(await env.read_file("notes/hello.txt", text=True), "hello world")
        self.assertEqual(await env.read_file("/workspace/notes/hello.txt", text=False), b"hello world")

        # Binary content raises UnicodeDecodeError when text=True.
        await env.write_file("bin.dat", b"\xff\xfe\x00")
        self.assertEqual(await env.read_file("bin.dat", text=False), b"\xff\xfe\x00")
        with self.assertRaises(UnicodeDecodeError):
            await env.read_file("bin.dat", text=True)

        # Missing file raises FileNotFoundError.
        with self.assertRaises(FileNotFoundError):
            await env.read_file("does-not-exist.txt")

        # Reading or writing a directory raises IsADirectoryError.
        with self.assertRaises(IsADirectoryError):
            await env.read_file("/workspace")
        with self.assertRaises(IsADirectoryError):
            await env.write_file("/workspace", "nope")

        # Permission denied translates to PermissionError.
        env.sandbox.files.next_error = FakeCodewireError(403, "denied")
        with self.assertRaises(PermissionError):
            await env.read_file("notes/hello.txt")

        # File larger than MAX_READ_FILE_SIZE raises OutputLimitExceededError before download.
        with mock.patch.object(compat.SandboxEnvironmentLimits, "MAX_READ_FILE_SIZE", 5):
            with self.assertRaises(compat.OutputLimitExceededError):
                await env.read_file("notes/hello.txt")

    async def test_cleanup_ignores_not_found_and_destroying_409(self) -> None:
        envs = await CodewireSandboxEnvironment.sample_init(
            "t_cleanup",
            CodewireSandboxConfig(
                services={
                    "default": CodewireServiceConfig(image="python:3.12-slim"),
                    "helper": CodewireServiceConfig(image="python:3.12-slim"),
                }
            ),
            {},
        )
        sb_default = envs["default"].sandbox  # type: ignore[attr-defined]
        sb_helper = envs["helper"].sandbox  # type: ignore[attr-defined]
        FakeSandbox.delete_errors[sb_default.id] = FakeCodewireError(404, "not found")
        FakeSandbox.delete_errors[sb_helper.id] = FakeCodewireError(
            409, "environment is already being destroyed"
        )

        await CodewireSandboxEnvironment.sample_cleanup("t_cleanup", None, envs, interrupted=False)
        self.assertTrue(sb_default.closed)
        self.assertTrue(sb_helper.closed)

        # cli_cleanup also ignores 409 destroying-in-progress.
        await CodewireSandboxEnvironment.cli_cleanup(sb_helper.id)

        # Unexpected errors raise when interrupted=False, and are swallowed when interrupted=True.
        FakeSandbox.delete_errors[sb_default.id] = RuntimeError("transient network failure")
        with self.assertRaisesRegex(RuntimeError, "transient network failure"):
            await CodewireSandboxEnvironment.sample_cleanup("t_cleanup", None, envs, interrupted=False)
        await CodewireSandboxEnvironment.sample_cleanup("t_cleanup", None, envs, interrupted=True)

    async def test_exec_validation_and_utf8_truncation(self) -> None:
        envs = await CodewireSandboxEnvironment.sample_init(
            "eval",
            CodewireSandboxConfig.single(image="python:3.12-slim"),
            {},
        )
        env = envs["default"]
        assert isinstance(env, CodewireSandboxEnvironment)

        with self.assertRaises(ValueError):
            await env.exec([])
        with self.assertRaises(ValueError):
            await env.exec(["echo", "hi"], timeout=0)
        with self.assertRaises(ValueError):
            await env.exec(["echo", "hi"], timeout=-5)
        with self.assertRaises(ValueError):
            await env.exec(["echo", "hi"], timeout=True)  # type: ignore[arg-type]

        # Binary and empty stdin pass through cleanly.
        env.sandbox.commands.next_result = FakeCommandResult(0, "", "")
        res = await env.exec(["cat"], input=b"\x00\x01")
        self.assertTrue(res.success)
        self.assertEqual(env.sandbox.commands.calls[-1]["stdin"], b"\x00\x01")

        # Permission denied translates to builtin PermissionError.
        env.sandbox.commands.next_error = FakeCodewireError(403, "forbidden")
        with self.assertRaises(PermissionError):
            await env.exec(["id"])

        # Multi-byte UTF-8 truncation stays valid UTF-8 and within byte budget.
        with mock.patch.object(compat.SandboxEnvironmentLimits, "MAX_EXEC_OUTPUT_SIZE", 5):
            env.sandbox.commands.next_result = FakeCommandResult(0, "éééé", "")
            with self.assertRaises(compat.OutputLimitExceededError) as ctx:
                await env.exec(["cat", "utf8.txt"])
            truncated = ctx.exception.truncated_output or ""
            self.assertLessEqual(len(truncated.encode("utf-8")), 5)

    async def test_write_and_read_file_with_user_and_conformance_edge_cases(self) -> None:
        envs = await CodewireSandboxEnvironment.sample_init(
            "eval",
            CodewireSandboxConfig.single(image="python:3.12-slim", working_directory="/workspace"),
            {},
        )
        env = envs["default"]
        assert isinstance(env, CodewireSandboxEnvironment)

        # Spaces, nested dirs, empty content, overwrite, and relative normalization.
        await env.write_file("dir with spaces/sub/../file.txt", "")
        self.assertEqual(await env.read_file("/workspace/dir with spaces/file.txt"), "")
        await env.write_file("dir with spaces/file.txt", "héllo 🌍")
        self.assertEqual(await env.read_file("dir with spaces/file.txt"), "héllo 🌍")

        # Symlink whose stat size is small but downloaded bytes exceed limit still raises.
        env.sandbox.files.files["/workspace/big_link"] = b"0123456789"
        env.sandbox.files.stat_override["/workspace/big_link"] = {
            "name": "big_link",
            "size": 3,
            "is_dir": False,
            "is_symlink": True,
        }
        with mock.patch.object(compat.SandboxEnvironmentLimits, "MAX_READ_FILE_SIZE", 5):
            with self.assertRaises(compat.OutputLimitExceededError):
                await env.read_file("big_link", text=False)

        # write_file with user routes through su and validates user.
        env.sandbox.commands.next_result = FakeCommandResult(0, "", "")
        await env.write_file("agent/out.txt", "owned", user="agent")
        write_call = env.sandbox.commands.calls[-1]
        self.assertEqual(write_call["cmd"][:5], ["su", "-s", "/bin/sh", "agent", "-c"])
        self.assertEqual(write_call["stdin"], "owned")

        env.sandbox.commands.next_result = FakeCommandResult(21, "", "")
        with self.assertRaises(IsADirectoryError):
            await env.write_file("/workspace", "nope", user="agent")

        with self.assertRaises(ValueError):
            await env.write_file("bad.txt", "x", user="-root")

        # read_file with user decodes base64 losslessly for text and binary.
        payload = b"\x00binary\xffdata"
        env.sandbox.commands.next_result = FakeCommandResult(
            0, base64.b64encode(payload).decode("ascii") + "\n", ""
        )
        self.assertEqual(await env.read_file("agent/bin.dat", text=False, user="agent"), payload)

        env.sandbox.commands.next_result = FakeCommandResult(2, "", "")
        with self.assertRaises(FileNotFoundError):
            await env.read_file("missing.txt", user="agent")

        env.sandbox.commands.next_result = FakeCommandResult(21, "", "")
        with self.assertRaises(IsADirectoryError):
            await env.read_file("/workspace", user="agent")

        env.sandbox.commands.next_result = FakeCommandResult(27, "", "")
        with self.assertRaises(compat.OutputLimitExceededError):
            await env.read_file("huge.bin", user="agent")

        env.sandbox.commands.next_result = FakeCommandResult(13, "", "Permission denied")
        with self.assertRaises(PermissionError):
            await env.read_file("secret.txt", user="agent")

    async def test_full_inspect_sample_lifecycle_with_files_setup_and_teardown(self) -> None:
        cfg = CodewireSandboxConfig.single(
            image="python:3.12-slim",
            network_policy="locked",
            working_directory="/workspace",
        )
        await CodewireSandboxEnvironment.task_init("coding_eval", cfg)
        envs = await CodewireSandboxEnvironment.sample_init(
            "coding_eval",
            cfg,
            metadata={"sample_id": "s-1"},
        )
        env = envs["default"]
        assert isinstance(env, CodewireSandboxEnvironment)

        # Simulate Inspect AI copying Sample(files=...) into the sandbox.
        sample_files = {
            "app/calc.py": "def add(a, b):\n    return a + b\n",
            "app/data.bin": b"\x89PNG\r\n\x1a\n",
        }
        for path, contents in sample_files.items():
            await env.write_file(path, contents)

        # Simulate Sample(setup=...) and solver bash tool execution.
        env.sandbox.commands.next_result = FakeCommandResult(0, "5\n", "")
        exec_res = await env.exec(["python3", "-c", "from app.calc import add; print(add(2, 3))"])
        self.assertTrue(exec_res.success)
        self.assertEqual(exec_res.stdout.strip(), "5")

        # Verify copied files roundtrip intact.
        self.assertIn("return a + b", await env.read_file("app/calc.py", text=True))
        self.assertEqual(await env.read_file("app/data.bin", text=False), b"\x89PNG\r\n\x1a\n")

        await CodewireSandboxEnvironment.sample_cleanup("coding_eval", cfg, envs, interrupted=False)
        await CodewireSandboxEnvironment.task_cleanup("coding_eval", cfg, cleanup=True)
        self.assertTrue(env.sandbox.deleted)
        self.assertTrue(env.sandbox.closed)


class RealInspectCompatTests(unittest.TestCase):
    def test_registers_with_real_inspect_ai_module_when_installed(self) -> None:
        inspect_mod = types.ModuleType("inspect_ai")
        inspect_util = types.ModuleType("inspect_ai.util")
        registered: dict[str, type[Any]] = {}

        class StubSandboxEnvironment:
            pass

        @dataclass
        class StubExecResult:
            success: bool
            returncode: int
            stdout: Any
            stderr: Any

        @dataclass
        class StubSandboxConnection:
            type: str
            command: str

        class StubLimits:
            MAX_EXEC_OUTPUT_SIZE = 10 * 1024 * 1024
            MAX_EXEC_OUTPUT_SIZE_STR = "10 MiB"
            MAX_READ_FILE_SIZE = 100 * 1024 * 1024
            MAX_READ_FILE_SIZE_STR = "100 MiB"

        class StubOutputLimitExceededError(Exception):
            def __init__(self, limit_str: str, truncated_output: str | None) -> None:
                self.limit_str = limit_str
                self.truncated_output = truncated_output
                super().__init__(limit_str)

        def stub_sandboxenv(name: str):
            def decorator(cls):
                registered[name] = cls
                return cls

            return decorator

        inspect_util.ExecResult = StubExecResult
        inspect_util.OutputLimitExceededError = StubOutputLimitExceededError
        inspect_util.SandboxConnection = StubSandboxConnection
        inspect_util.SandboxEnvironment = StubSandboxEnvironment
        inspect_util.SandboxEnvironmentConfigType = Any
        inspect_util.SandboxEnvironmentLimits = StubLimits
        inspect_util.sandboxenv = stub_sandboxenv

        with mock.patch.dict(sys.modules, {"inspect_ai": inspect_mod, "inspect_ai.util": inspect_util}):
            import inspect_codewire._compat as icompat
            import inspect_codewire.sandbox as isandbox

            importlib.reload(icompat)
            importlib.reload(isandbox)
            self.assertTrue(icompat.INSPECT_AI_INSTALLED)
            self.assertIs(registered.get("codewire"), isandbox.CodewireSandboxEnvironment)
            self.assertTrue(issubclass(isandbox.CodewireSandboxEnvironment, StubSandboxEnvironment))

        import inspect_codewire._compat as icompat
        import inspect_codewire.sandbox as isandbox

        importlib.reload(icompat)
        importlib.reload(isandbox)


if __name__ == "__main__":
    unittest.main()
