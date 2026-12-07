"""Offline unit, contract, and security tests for the OpenHands Codewire runtime."""

from __future__ import annotations

import ast
import importlib
import os
import posixpath
import socket
import sys
import tempfile
import tomllib
import types
import unittest
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest import mock

import codewire_openhands._compat as compat
from codewire_openhands import (
    AgentRuntimeDisconnectedError,
    AgentRuntimeTimeoutError,
    AgentRuntimeUnavailableError,
    CodewireRuntime,
    CodewireRuntimeConfig,
    CodewireRuntimeLimits,
    OutputLimitExceededError,
    register_with_openhands,
)
from codewire_openhands._compat import (
    CmdOutputObservation,
    CmdRunAction,
    ErrorObservation,
    FileEditAction,
    FileEditObservation,
    FileReadAction,
    FileReadObservation,
    FileWriteAction,
    FileWriteObservation,
)
from codewire_openhands._security import (
    resolve_sandbox_path,
    truncate_utf8,
    validate_entry_name,
    validate_env_vars,
    validate_http_url,
    validate_plugin_name,
    validate_port,
    validate_user,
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
class FakeSessionStatus:
    session_id: str
    state: str = "running"
    exit_code: int | None = None


@dataclass
class FakeOutputChunk:
    text: str


@dataclass
class FakeOutputPage:
    chunks: list[FakeOutputChunk] = field(default_factory=list)


@dataclass
class FakeSnapshot:
    id: str
    name: str
    state: str = "ready"


class FakeCommandHandle:
    def __init__(
        self,
        session_id: str,
        command: list[str],
        *,
        state: str = "running",
        exit_code: int | None = None,
        output_text: str = "",
    ) -> None:
        self.session_id = session_id
        self.command = list(command)
        self._state = state
        self._exit_code = exit_code
        self._output_text = output_text
        self.killed = False

    def status(self) -> FakeSessionStatus:
        return FakeSessionStatus(
            session_id=self.session_id,
            state=self._state,
            exit_code=self._exit_code,
        )

    def read_output(self, *, offset: int = 0, allow_history_gap: bool = False) -> FakeOutputPage:
        chunks = [FakeOutputChunk(self._output_text)] if self._output_text else []
        return FakeOutputPage(chunks=chunks)

    def kill(self) -> None:
        self.killed = True
        self._state = "stopped"


class FakeSandboxCommands:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.bg_handles: list[FakeCommandHandle] = []
        self.next_result: FakeCommandResult = FakeCommandResult(0, "ok\n", "")
        self.next_error: BaseException | None = None
        self.next_bg_error: BaseException | None = None
        self.next_bg_state: str = "running"
        self.next_bg_exit_code: int | None = None
        self.next_bg_output: str = ""

    def run(
        self,
        cmd: Any,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        background: bool = False,
        stdin: str | bytes | None = None,
        **kwargs: Any,
    ) -> Any:
        self.calls.append(
            {
                "cmd": cmd,
                "cwd": cwd,
                "env": dict(env) if env is not None else None,
                "timeout": timeout,
                "background": background,
                "stdin": stdin,
                **kwargs,
            }
        )
        if background:
            if self.next_bg_error is not None:
                err = self.next_bg_error
                self.next_bg_error = None
                raise err
            handle = FakeCommandHandle(
                f"sess_{len(self.bg_handles) + 1}",
                list(cmd),
                state=self.next_bg_state,
                exit_code=self.next_bg_exit_code,
                output_text=self.next_bg_output,
            )
            self.bg_handles.append(handle)
            return handle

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
        self.list_override: dict[str, list[dict[str, Any]]] = {}
        self.write_many_batches: list[list[tuple[str, bytes]]] = []
        self.next_error: BaseException | None = None

    def make_dir(self, path: str, *, parents: bool = True, mode: int = 0) -> None:
        norm = posixpath.normpath(path)
        self.dirs.add(norm)

    def exists(self, path: str) -> bool:
        norm = posixpath.normpath(path)
        return norm in self.files or norm in self.dirs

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
        self._register_parents(norm)
        self.files[norm] = raw

    def write_many(self, files: list[tuple[str, bytes]]) -> list[dict[str, Any]]:
        batch = [(posixpath.normpath(p), bytes(d)) for p, d in files]
        self.write_many_batches.append(batch)
        for path, raw in batch:
            self._register_parents(path)
            self.files[path] = raw
        return [{"path": p, "size": len(d)} for p, d in batch]

    def read_bytes(self, path: str) -> bytes:
        if self.next_error is not None:
            err = self.next_error
            self.next_error = None
            raise err
        norm = posixpath.normpath(path)
        if norm not in self.files:
            raise FakeCodewireError(404, f"missing: {norm}", reason="FILE_NOT_FOUND")
        return self.files[norm]

    def list(self, path: str = "/") -> list[dict[str, Any]]:
        norm = posixpath.normpath(path)
        if norm in self.list_override:
            return list(self.list_override[norm])
        prefix = "/" if norm == "/" else norm + "/"
        seen: dict[str, dict[str, Any]] = {}
        for d in sorted(self.dirs):
            if d.startswith(prefix) and d != norm:
                rest = d[len(prefix) :]
                if "/" not in rest:
                    seen[rest] = {"name": rest, "is_dir": True, "is_symlink": False, "size": 0}
        for f, raw in sorted(self.files.items()):
            if f.startswith(prefix):
                rest = f[len(prefix) :]
                if "/" in rest:
                    child = rest.split("/", 1)[0]
                    seen.setdefault(child, {"name": child, "is_dir": True, "is_symlink": False, "size": 0})
                else:
                    seen[rest] = {"name": rest, "is_dir": False, "is_symlink": False, "size": len(raw)}
        return list(seen.values())

    def _register_parents(self, norm: str) -> None:
        parent = posixpath.dirname(norm)
        while parent and parent not in self.dirs:
            self.dirs.add(parent)
            if parent == "/":
                break
            parent = posixpath.dirname(parent)


class FakeSandboxPorts:
    def __init__(self, sandbox_id: str) -> None:
        self._sandbox_id = sandbox_id
        self.calls: list[dict[str, Any]] = []
        self.next_error: BaseException | None = None
        self.url_override: dict[int, str] = {}

    def url(self, port: int, *, access: str | None = None, label: str | None = None) -> str:
        self.calls.append({"port": port, "access": access, "label": label})
        if self.next_error is not None:
            err = self.next_error
            self.next_error = None
            raise err
        if port in self.url_override:
            return self.url_override[port]
        return f"https://p{port}-{self._sandbox_id}.preview.codewire.test"


class FakeEnvironment:
    def __init__(self, sandbox: FakeSandbox) -> None:
        self._sandbox = sandbox
        self.desired_state = "running"
        self.suspend_calls = 0
        self.resume_calls = 0

    def suspend(self) -> None:
        self.suspend_calls += 1
        self._sandbox.state = "suspended"

    def resume(self) -> None:
        self.resume_calls += 1
        self._sandbox.state = "running"


class FakeSandbox:
    created_calls: list[dict[str, Any]] = []
    instances: dict[str, FakeSandbox] = {}
    on_create_hook: Any | None = None

    def __init__(self, sandbox_id: str, create_kwargs: dict[str, Any]) -> None:
        self.id = sandbox_id
        self.create_kwargs = create_kwargs
        self.labels = dict(create_kwargs.get("labels", {}))
        self.state = "running"
        self.commands = FakeSandboxCommands()
        self.files = FakeSandboxFiles()
        self.ports = FakeSandboxPorts(sandbox_id)
        self.environment = FakeEnvironment(self)
        self.started_calls = 0
        self.stopped_calls = 0
        self.wait_ready_calls = 0
        self.refresh_calls = 0
        self.refresh_states: list[str] = []
        self.async_stop = False
        self.timeout_extensions: list[int] = []
        self.snapshots: list[str | None] = []
        self.deleted = False
        self.closed = False
        self.delete_error: BaseException | None = None

    @classmethod
    def reset(cls) -> None:
        cls.created_calls = []
        cls.instances = {}
        cls.on_create_hook = None

    @classmethod
    def create(cls, **kwargs: Any) -> FakeSandbox:
        cls.created_calls.append(dict(kwargs))
        sandbox_id = f"sb_{len(cls.instances) + 1}"
        sb = cls(sandbox_id, dict(kwargs))
        if callable(cls.on_create_hook):
            cls.on_create_hook(sb)
        cls.instances[sandbox_id] = sb
        return sb

    @classmethod
    def get(cls, sandbox_id: str, **kwargs: Any) -> FakeSandbox:
        if sandbox_id not in cls.instances:
            raise FakeCodewireError(404, f"sandbox not found: {sandbox_id}")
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

    def start(self) -> None:
        self.started_calls += 1
        self.state = "running"

    def stop(self) -> None:
        self.stopped_calls += 1
        self.environment.desired_state = "stopped"
        if not self.async_stop:
            self.state = "stopped"

    def refresh(self) -> FakeSandbox:
        self.refresh_calls += 1
        if self.refresh_states:
            self.state = self.refresh_states.pop(0)
        return self

    def wait_ready(self, *, timeout: float = 300, interval: float = 2) -> None:
        self.wait_ready_calls += 1

    def set_timeout(self, seconds: int) -> None:
        self.timeout_extensions.append(seconds)

    def snapshot(self, name: str | None = None) -> FakeSnapshot:
        self.snapshots.append(name)
        return FakeSnapshot(id=f"snap_{len(self.snapshots)}", name=name or "auto")

    def delete(self) -> None:
        if self.delete_error is not None:
            raise self.delete_error
        self.deleted = True
        self.state = "destroyed"

    def close(self) -> None:
        self.closed = True


class OfflineGuardTestCase(unittest.TestCase):
    """Fail immediately if any offline test attempts real network egress."""

    def setUp(self) -> None:
        super().setUp()
        FakeSandbox.reset()
        self._socket_patch = mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("Offline unit tests must never open real network sockets"),
        )
        self._urlopen_patch = mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("Offline unit tests must never perform real HTTP requests"),
        )
        self._socket_patch.start()
        self._urlopen_patch.start()

    def tearDown(self) -> None:
        self._urlopen_patch.stop()
        self._socket_patch.stop()
        super().tearDown()


class ConfigAndSdkContractTests(OfflineGuardTestCase):
    def test_pyproject_metadata_license_and_entry_point(self) -> None:
        pkg_root = Path(__file__).resolve().parents[1]
        pyproject = tomllib.loads((pkg_root / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["name"], "codewire-openhands")
        self.assertEqual(pyproject["project"]["license"], "MIT")
        self.assertEqual(pyproject["project"]["license-files"], ["LICENSE"])
        entry_points = pyproject["project"]["entry-points"]["openhands.runtimes"]
        self.assertEqual(entry_points["codewire"], "codewire_openhands:CodewireRuntime")

        repo_root = pkg_root.parents[1]
        self.assertEqual(
            (pkg_root / "LICENSE").read_bytes(),
            (repo_root / "LICENSE-MIT").read_bytes(),
        )

    def test_config_resolution_precedence_and_redaction(self) -> None:
        sandbox_cfg = types.SimpleNamespace(
            runtime_container_image="ghcr.io/example/openhands-runtime:latest",
            base_container_image="python:3.12-slim",
            timeout=900,
            keep_runtime_alive=True,
            user_id=1000,
            remote_runtime_resource_factor=2,
            runtime_startup_env_vars={"FROM_OH": "1", "SHARED": "oh"},
        )
        oh_cfg = types.SimpleNamespace(
            sandbox=sandbox_cfg,
            workspace_mount_path_in_sandbox="/workspace/repo",
        )
        cfg = CodewireRuntimeConfig.resolve(
            openhands_config=oh_cfg,
            sid="Session_42/alpha",
            env={"SHARED": "explicit", "EXTRA": "2"},
            app_ports=[3000, 8080],
            enable_vscode=True,
            network_policy="locked",
            api_key="cw_secret_test_token",
            environ={},
        )
        self.assertEqual(cfg.image, "ghcr.io/example/openhands-runtime:latest")
        self.assertEqual(cfg.name, "openhands-session-42-alpha")
        self.assertEqual(cfg.working_directory, "/workspace/repo")
        self.assertEqual(cfg.timeout, 900)
        self.assertTrue(cfg.keep_runtime_alive)
        self.assertEqual(cfg.user_id, 1000)
        self.assertEqual(cfg.vscode_port, 60001)
        self.assertEqual(cfg.app_ports, (3000, 8080))
        self.assertEqual(cfg.port_access, "org_members")
        self.assertEqual(cfg.resources, {"cpu": 4, "memory_mib": 8192})
        self.assertEqual(cfg.env, {"FROM_OH": "1", "SHARED": "explicit", "EXTRA": "2"})
        self.assertEqual(cfg.labels["integration"], "openhands")
        self.assertEqual(cfg.labels["openhands.sid"], "Session_42/alpha")
        self.assertEqual(cfg.network_policy, "locked")
        # Ensure API key is never leaked in repr().
        self.assertNotIn("cw_secret_test_token", repr(cfg))

    def test_config_validation_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            CodewireRuntimeConfig.resolve(environ={})
        with self.assertRaises(ValueError):
            CodewireRuntimeConfig.resolve(preset="a", preset_id="b", environ={})
        with self.assertRaises(ValueError):
            CodewireRuntimeConfig.resolve(image="img", mode="bogus", environ={})  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            CodewireRuntimeConfig.resolve(image="img", pause_mode="freeze", environ={})  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            CodewireRuntimeConfig.resolve(image="img", port_access="everyone", environ={})
        with self.assertRaises(ValueError):
            CodewireRuntimeConfig.resolve(image="img", action_execution_server_port=70000, environ={})
        with self.assertRaises(TypeError):
            CodewireRuntimeConfig.resolve(image="img", action_execution_server_cmd="python -m server", environ={})  # type: ignore[arg-type]

    def test_sdk_contract_matches_libs_sdk_python_signatures(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        sandbox_src = (repo_root / "libs/sdk-python/codewire/sandbox.py").read_text(encoding="utf-8")
        env_src = (repo_root / "libs/sdk-python/codewire/environment.py").read_text(encoding="utf-8")

        def method_kwarg_names(source: str, class_name: str, method_name: str) -> set[str]:
            tree = ast.parse(source)
            for node in tree.body:
                if isinstance(node, ast.ClassDef) and node.name == class_name:
                    for item in node.body:
                        if isinstance(item, ast.FunctionDef) and item.name == method_name:
                            return {a.arg for a in item.args.args} | {a.arg for a in item.args.kwonlyargs}
            raise AssertionError(f"Could not find {class_name}.{method_name}")

        create_params = method_kwarg_names(sandbox_src, "Sandbox", "create")
        cfg = CodewireRuntimeConfig.resolve(
            image="python:3.12-slim",
            preset="dev",
            snapshot="snap_1",
            env={"FOO": "bar"},
            resources={"cpu": 2, "memory_mib": 2048, "disk_gib": 20},
            labels={"team": "agents"},
            network_policy="locked",
            isolation_tier="vm",
            visibility="org",
            profile="ci",
            network="mesh-1",
            timeout=600,
            wait_timeout=120.0,
            api_key="cw_key",
            organization_id="org_1",
            api_url="https://codewire.sh",
            environ={},
        )
        produced_keys = set(cfg.to_sandbox_create_kwargs().keys())
        self.assertTrue(
            produced_keys.issubset(create_params),
            f"Unexpected Sandbox.create kwargs: {sorted(produced_keys - create_params)}",
        )

        # Verify other SDK method contracts used by CodewireRuntime exist with expected parameters.
        self.assertTrue({"cmd", "cwd", "env", "timeout", "background", "stdin"}.issubset(
            method_kwarg_names(sandbox_src, "SandboxCommands", "run")
        ))
        self.assertTrue({"port", "access", "label"}.issubset(
            method_kwarg_names(sandbox_src, "SandboxPorts", "url")
        ))
        self.assertIn("name", method_kwarg_names(sandbox_src, "Sandbox", "snapshot"))
        self.assertIn("seconds", method_kwarg_names(sandbox_src, "Sandbox", "set_timeout"))
        self.assertIn("timeout", method_kwarg_names(sandbox_src, "Sandbox", "wait_ready"))
        self.assertIn("self", method_kwarg_names(env_src, "Environment", "suspend"))
        self.assertIn("self", method_kwarg_names(env_src, "Environment", "resume"))


class ActionServerLifecycleTests(OfflineGuardTestCase):
    def test_connect_exec_pause_resume_snapshot_and_close(self) -> None:
        probe_calls: list[tuple[str, dict[str, str]]] = []
        probe_responses: list[tuple[int, bytes]] = [
            (503, b"starting"),
            (200, b'{"status":"ok"}'),
            (200, b'{"status":"ok"}'),  # check_if_alive()
            (200, b'{"status":"ok"}'),  # live resume probe
            (200, b'{"status":"ok"}'),  # live resume wait_until_alive
        ]
        exec_calls: list[dict[str, Any]] = []

        def fake_probe(url: str, headers: Any, timeout: float) -> tuple[int, bytes]:
            probe_calls.append((url, dict(headers)))
            return probe_responses.pop(0) if probe_responses else (200, b"ok")

        def fake_executor(
            method: str,
            url: str,
            body: Any,
            headers: Any,
            timeout: float,
            max_bytes: int,
        ) -> tuple[int, Any]:
            exec_calls.append({"method": method, "url": url, "body": body, "headers": dict(headers)})
            return 200, {
                "observation": "run",
                "content": "hello from action server\n",
                "extras": {"exit_code": 0, "command": "echo hi"},
            }

        rt = CodewireRuntime(
            sid="task-101",
            mode="action_server",
            image="docker.all-hands.dev/all-hands-ai/runtime:test",
            plugins=["agent_skills", types.SimpleNamespace(name="jupyter")],
            vscode_port=60001,
            app_ports=[8000],
            alive_poll_interval=0.001,
            alive_timeout=2.0,
            sandbox_cls=FakeSandbox,
            http_probe=fake_probe,
            http_executor=fake_executor,
        )

        import asyncio

        asyncio.run(rt.connect())

        self.assertTrue(rt.runtime_initialized)
        self.assertEqual(rt.sandbox_id, "sb_1")
        self.assertEqual(rt.api_url, "https://p60000-sb_1.preview.codewire.test")
        self.assertEqual(rt.vscode_url, "https://p60001-sb_1.preview.codewire.test")
        self.assertEqual(rt.web_hosts, {"https://p8000-sb_1.preview.codewire.test": 8000})
        self.assertIsNotNone(rt.session_api_key)

        # Verify background server argv and env (SESSION_API_KEY in env, NOT argv).
        bg_call = rt.sandbox.commands.calls[0]
        self.assertTrue(bg_call["background"])
        self.assertIn("--plugins", bg_call["cmd"])
        self.assertIn("agent_skills", bg_call["cmd"])
        self.assertIn("jupyter", bg_call["cmd"])
        self.assertNotIn(rt.session_api_key, bg_call["cmd"])
        self.assertEqual(bg_call["env"]["SESSION_API_KEY"], rt.session_api_key)

        # Verify /alive probe sent X-Session-API-Key header.
        self.assertTrue(probe_calls[0][0].endswith("/alive"))
        self.assertEqual(probe_calls[0][1]["X-Session-API-Key"], rt.session_api_key)

        # Health check succeeds.
        rt.check_if_alive()

        # Run action hits /execute_action with auth header.
        obs = rt.run(CmdRunAction(command="echo hi"))
        self.assertIsInstance(obs, CmdOutputObservation)
        self.assertEqual(obs.exit_code, 0)
        self.assertIn("hello from action server", obs.content)
        self.assertEqual(exec_calls[0]["headers"]["X-Session-API-Key"], rt.session_api_key)

        # Snapshot and TTL extension.
        snap = rt.snapshot("before-refactor")
        self.assertEqual(snap.id, "snap_1")
        rt.extend_timeout(1800)
        self.assertEqual(rt.sandbox.timeout_extensions, [1800])

        # Live suspend / resume preserves running server without relaunching.
        rt.pause()
        self.assertTrue(rt.is_paused)
        self.assertEqual(rt.sandbox.environment.suspend_calls, 1)
        self.assertEqual(rt.sandbox.state, "suspended")

        rt.resume()
        self.assertFalse(rt.is_paused)
        self.assertEqual(rt.sandbox.environment.resume_calls, 1)
        self.assertEqual(len(rt.sandbox.commands.bg_handles), 1)

        # Close deletes created sandbox and closes transport cleanly (and is idempotent).
        sb = rt.sandbox
        rt.close()
        rt.close()
        self.assertTrue(sb.deleted)
        self.assertTrue(sb.closed)
        self.assertTrue(sb.commands.bg_handles[0].killed)

    def test_cold_stop_resume_relaunches_action_server(self) -> None:
        alive_state = {"ready": True}

        def fake_probe(url: str, headers: Any, timeout: float) -> tuple[int, bytes]:
            return (200, b"ok") if alive_state["ready"] else (502, b"down")

        rt = CodewireRuntime(
            sid="cold-stop",
            mode="action_server",
            pause_mode="stop",
            image="runtime:test",
            alive_poll_interval=0.001,
            sandbox_cls=FakeSandbox,
            http_probe=fake_probe,
        )

        import asyncio

        asyncio.run(rt.connect())
        self.assertEqual(len(rt.sandbox.commands.bg_handles), 1)

        rt.pause()
        self.assertEqual(rt.sandbox.stopped_calls, 1)
        self.assertEqual(rt.sandbox.state, "stopped")

        # First probe after cold start sees server down; after relaunch it comes back up.
        calls = {"n": 0}

        def cold_probe(url: str, headers: Any, timeout: float) -> tuple[int, bytes]:
            calls["n"] += 1
            return (502, b"starting") if calls["n"] == 1 else (200, b"ok")

        rt._http_probe = cold_probe
        rt.resume()
        self.assertEqual(rt.sandbox.started_calls, 1)
        self.assertEqual(len(rt.sandbox.commands.bg_handles), 2)
        rt.close()

    def test_partial_init_cleanup_on_port_expose_failure(self) -> None:
        def break_ports(sb: FakeSandbox) -> None:
            sb.ports.next_error = RuntimeError("port quota exceeded")

        FakeSandbox.on_create_hook = break_ports
        rt = CodewireRuntime(
            sid="fail-port",
            mode="action_server",
            image="runtime:test",
            sandbox_cls=FakeSandbox,
        )

        import asyncio

        with self.assertRaisesRegex(RuntimeError, "port quota exceeded"):
            asyncio.run(rt.connect())

        created_sb = FakeSandbox.instances["sb_1"]
        self.assertTrue(created_sb.deleted)
        self.assertTrue(created_sb.closed)
        self.assertFalse(rt.runtime_initialized)
        self.assertEqual(rt.api_url, "")

    def test_partial_init_cleanup_on_early_server_crash(self) -> None:
        def crash_server(sb: FakeSandbox) -> None:
            sb.commands.next_bg_state = "failed"
            sb.commands.next_bg_exit_code = 137
            sb.commands.next_bg_output = "ImportError: missing openhands"

        FakeSandbox.on_create_hook = crash_server
        rt = CodewireRuntime(
            sid="fail-crash",
            mode="action_server",
            image="runtime:test",
            alive_timeout=5.0,
            alive_poll_interval=0.01,
            sandbox_cls=FakeSandbox,
            http_probe=lambda url, h, t: (503, b"down"),
        )

        import asyncio

        with self.assertRaises(AgentRuntimeUnavailableError) as ctx:
            asyncio.run(rt.connect())
        self.assertIn("137", str(ctx.exception))
        self.assertIn("ImportError", str(ctx.exception))

        created_sb = FakeSandbox.instances["sb_1"]
        self.assertTrue(created_sb.deleted)
        self.assertTrue(created_sb.closed)

    def test_partial_init_cleanup_on_alive_timeout(self) -> None:
        rt = CodewireRuntime(
            sid="fail-timeout",
            mode="action_server",
            image="runtime:test",
            alive_timeout=0.02,
            alive_poll_interval=0.005,
            sandbox_cls=FakeSandbox,
            http_probe=lambda url, h, t: (503, b"not ready"),
        )

        import asyncio

        with self.assertRaises(AgentRuntimeTimeoutError):
            asyncio.run(rt.connect())

        created_sb = FakeSandbox.instances["sb_1"]
        self.assertTrue(created_sb.deleted)
        self.assertTrue(created_sb.closed)

    def test_attach_to_existing_resumes_and_does_not_delete_on_close_or_error(self) -> None:
        existing = FakeSandbox.create(
            labels={"integration": "openhands", "openhands.sid": "existing-sid"}
        )
        existing.state = "suspended"

        # Failed attach does NOT delete existing sandbox.
        rt_fail = CodewireRuntime(
            sid="existing-sid",
            mode="action_server",
            attach_to_existing=True,
            alive_timeout=0.02,
            alive_poll_interval=0.005,
            sandbox_cls=FakeSandbox,
            http_probe=lambda url, h, t: (503, b"still dead"),
        )

        import asyncio

        with self.assertRaises(AgentRuntimeTimeoutError):
            asyncio.run(rt_fail.connect())
        self.assertFalse(existing.deleted)
        self.assertEqual(existing.environment.resume_calls, 1)

        # Successful attach by sandbox_id keeps sandbox alive on close.
        rt_ok = CodewireRuntime(
            sid="existing-sid",
            mode="action_server",
            attach_to_existing=True,
            sandbox_id=existing.id,
            alive_poll_interval=0.001,
            sandbox_cls=FakeSandbox,
            http_probe=lambda url, h, t: (200, b"ok"),
        )
        asyncio.run(rt_ok.connect())
        self.assertEqual(rt_ok.sandbox_id, existing.id)
        rt_ok.close()
        self.assertFalse(existing.deleted)
        self.assertTrue(existing.closed)

    def test_keep_runtime_alive_and_from_snapshot(self) -> None:
        rt = CodewireRuntime.from_snapshot(
            "snap_ready_99",
            sid="branch-1",
            mode="bridge",
            keep_runtime_alive=True,
            sandbox_cls=FakeSandbox,
        )

        import asyncio

        asyncio.run(rt.connect())
        self.assertEqual(FakeSandbox.created_calls[0]["snapshot"], "snap_ready_99")
        sb = rt.sandbox
        rt.close()
        self.assertFalse(sb.deleted)
        self.assertTrue(sb.closed)


class BridgeModeAndFileTransferTests(OfflineGuardTestCase):
    def _connect_bridge(self, **kwargs: Any) -> CodewireRuntime:
        rt = CodewireRuntime(
            sid="bridge-1",
            mode="bridge",
            image="python:3.12-slim",
            sandbox_cls=FakeSandbox,
            **kwargs,
        )
        import asyncio

        asyncio.run(rt.connect())
        return rt

    def test_bridge_run_read_write_edit_and_list_files(self) -> None:
        rt = self._connect_bridge(restrict_paths_to_workspace=True)

        # Write file.
        write_obs = rt.write(FileWriteAction(path="src/app.py", content="def add(a, b):\n    return a - b\n"))
        self.assertIsInstance(write_obs, FileWriteObservation)
        self.assertEqual(write_obs.path, "/workspace/src/app.py")

        # Read full and line-range.
        read_obs = rt.read(FileReadAction(path="src/app.py"))
        self.assertIsInstance(read_obs, FileReadObservation)
        self.assertIn("return a - b", read_obs.content)

        range_obs = rt.read(FileReadAction(path="src/app.py", view_range=[2, 2]))
        self.assertIsInstance(range_obs, FileReadObservation)
        self.assertEqual(range_obs.content, "    return a - b\n")

        # Edit str_replace + insert + create.
        edit_obs = rt.edit(
            FileEditAction(
                path="src/app.py",
                command="str_replace",
                old_str="return a - b",
                new_str="return a + b",
            )
        )
        self.assertIsInstance(edit_obs, FileEditObservation)
        self.assertIn("+    return a + b", edit_obs.diff)

        insert_obs = rt.edit(
            FileEditAction(
                path="src/app.py",
                command="insert",
                insert_line=0,
                new_str="# math module",
            )
        )
        self.assertIsInstance(insert_obs, FileEditObservation)
        self.assertTrue(rt.read("src/app.py").content.startswith("# math module\n"))

        create_obs = rt.edit(
            FileEditAction(path="README.txt", command="create", file_text="hello\n")
        )
        self.assertIsInstance(create_obs, FileEditObservation)
        self.assertFalse(create_obs.prev_exist)

        # Duplicate create returns ErrorObservation.
        dup_obs = rt.edit(FileEditAction(path="README.txt", command="create", file_text="dup"))
        self.assertIsInstance(dup_obs, ErrorObservation)

        # Ambiguous str_replace returns ErrorObservation.
        rt.write(FileWriteAction(path="dup.txt", content="x\nx\n"))
        ambig = rt.edit(FileEditAction(path="dup.txt", command="str_replace", old_str="x", new_str="y"))
        self.assertIsInstance(ambig, ErrorObservation)

        # List files returns sorted entries with trailing / on dirs.
        self.assertEqual(rt.list_files(), ["README.txt", "dup.txt", "src/"])

        # Run command with env and check output.
        rt.add_env_vars({"APP_ENV": "test"})
        rt.sandbox.commands.next_result = FakeCommandResult(0, "2 passed\n", "")
        run_obs = rt.run(CmdRunAction(command="pytest -q", timeout=30))
        self.assertIsInstance(run_obs, CmdOutputObservation)
        self.assertEqual(run_obs.exit_code, 0)
        self.assertEqual(run_obs.content, "2 passed\n")
        last_cmd = rt.sandbox.commands.calls[-1]
        self.assertEqual(last_cmd["cmd"], ["/bin/sh", "-c", "pytest -q"])
        self.assertEqual(last_cmd["env"]["APP_ENV"], "test")
        self.assertEqual(last_cmd["timeout"], 30)

        rt.close()

    def test_copy_to_and_copy_from_and_download_dir(self) -> None:
        rt = self._connect_bridge()
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "src"
            (src_dir / "nested").mkdir(parents=True)
            (src_dir / "empty").mkdir()
            (src_dir / "a.txt").write_text("alpha", encoding="utf-8")
            (src_dir / "nested" / "b.bin").write_bytes(b"\x00\x01\x02")

            rt.copy_to(src_dir, "/workspace/project", recursive=True)
            self.assertEqual(rt.sandbox.files.files["/workspace/project/a.txt"], b"alpha")
            self.assertEqual(rt.sandbox.files.files["/workspace/project/nested/b.bin"], b"\x00\x01\x02")
            self.assertIn("/workspace/project/empty", rt.sandbox.files.dirs)

            # Single file copy_to places file inside destination dir.
            single = Path(tmp) / "note.md"
            single.write_text("note", encoding="utf-8")
            rt.copy_to(single, "/workspace/project")
            self.assertEqual(rt.sandbox.files.files["/workspace/project/note.md"], b"note")

            # copy_from produces a valid zip archive.
            zip_path = rt.copy_from("/workspace/project")
            try:
                with zipfile.ZipFile(zip_path, "r") as zf:
                    names = sorted(zf.namelist())
                    self.assertEqual(names, ["a.txt", "nested/b.bin", "note.md"])
                    self.assertEqual(zf.read("a.txt"), b"alpha")
                    self.assertEqual(zf.read("nested/b.bin"), b"\x00\x01\x02")
            finally:
                zip_path.unlink(missing_ok=True)

            # download_dir writes tree safely.
            out_dir = Path(tmp) / "out"
            rt.download_dir("/workspace/project", out_dir)
            self.assertEqual((out_dir / "a.txt").read_text(encoding="utf-8"), "alpha")
            self.assertEqual((out_dir / "nested" / "b.bin").read_bytes(), b"\x00\x01\x02")
        rt.close()


class SecurityHardeningTests(OfflineGuardTestCase):
    def test_security_validators_block_injection_and_traversal(self) -> None:
        # Path traversal & control chars.
        with self.assertRaises(ValueError):
            resolve_sandbox_path("/workspace", "../../etc/passwd", restrict_to_workspace=True)
        with self.assertRaises(ValueError):
            resolve_sandbox_path("/workspace", "/etc/passwd", restrict_to_workspace=True)
        with self.assertRaises(ValueError):
            resolve_sandbox_path("/workspace", "foo\x00bar")
        with self.assertRaises(ValueError):
            resolve_sandbox_path("/workspace", "foo\\bar")

        # Entry names.
        for bad in ("", ".", "..", "../evil", "a/b", "a\\b", "bad\x00name", "bad\nname"):
            with self.assertRaises(ValueError):
                validate_entry_name(bad)

        # User flag/shell injection.
        for bad_user in ("", "-c", "--login", "root;id", "root id", "root\nid"):
            with self.assertRaises(ValueError):
                validate_user(bad_user)
        self.assertEqual(validate_user("openhands"), "openhands")

        # Plugin flag injection.
        for bad_plugin in ("", "--eval", "-p", "jupyter;rm", "foo/bar"):
            with self.assertRaises(ValueError):
                validate_plugin_name(bad_plugin)

        # Env var key injection.
        with self.assertRaises(ValueError):
            validate_env_vars({"BAD=KEY": "1"})
        with self.assertRaises(ValueError):
            validate_env_vars({"GOOD": "val\x00nul"})

        # Port & URL scheme validation.
        with self.assertRaises(ValueError):
            validate_port(0)
        with self.assertRaises(ValueError):
            validate_port(True)  # type: ignore[arg-type]
        for bad_url in ("file:///etc/passwd", "ftp://example.com", "http://", "https://a\nb"):
            with self.assertRaises(ValueError):
                validate_http_url(bad_url)
        self.assertEqual(validate_http_url("https://example.com/path/"), "https://example.com/path")

        # Truncation helper guarantees exact UTF-8 byte ceiling.
        capped, truncated = truncate_utf8("hello " * 100, 32)
        self.assertTrue(truncated)
        self.assertLessEqual(len(capped.encode("utf-8")), 32)

    def test_copy_to_blocks_symlink_escape(self) -> None:
        rt = CodewireRuntime(
            sid="sec-symlink",
            mode="bridge",
            image="python:3.12-slim",
            sandbox_cls=FakeSandbox,
        )
        import asyncio

        asyncio.run(rt.connect())
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "secret.txt"
            outside.write_text("top-secret", encoding="utf-8")
            upload_root = Path(tmp) / "upload"
            upload_root.mkdir()
            (upload_root / "escape.txt").symlink_to(outside)

            with self.assertRaisesRegex(ValueError, "escaping"):
                rt.copy_to(upload_root, "/workspace/in", recursive=True)

            # Directory symlink escape also refused.
            upload_root2 = Path(tmp) / "upload2"
            upload_root2.mkdir()
            outside_dir = Path(tmp) / "outside_dir"
            outside_dir.mkdir()
            (upload_root2 / "escape_dir").symlink_to(outside_dir, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "escaping"):
                rt.copy_to(upload_root2, "/workspace/in2", recursive=True)
        rt.close()

    def test_copy_from_and_download_dir_skip_symlinks_and_block_traversal(self) -> None:
        rt = CodewireRuntime(
            sid="sec-download",
            mode="bridge",
            image="python:3.12-slim",
            sandbox_cls=FakeSandbox,
        )
        import asyncio

        asyncio.run(rt.connect())
        rt.sandbox.files.write("/workspace/out/good.txt", b"safe")
        rt.sandbox.files.list_override["/workspace/out"] = [
            {"name": "good.txt", "is_dir": False, "is_symlink": False, "size": 4},
            {"name": "link.txt", "is_dir": False, "is_symlink": True, "size": 4},
        ]
        zip_path = rt.copy_from("/workspace/out")
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                self.assertEqual(zf.namelist(), ["good.txt"])
        finally:
            zip_path.unlink(missing_ok=True)

        # Traversal entry name refused in both copy_from and download_dir.
        rt.sandbox.files.list_override["/workspace/out"] = [
            {"name": "../evil.txt", "is_dir": False, "is_symlink": False, "size": 4},
        ]
        with self.assertRaisesRegex(ValueError, "Unsafe remote entry"):
            rt.copy_from("/workspace/out")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "Unsafe remote entry"):
                rt.download_dir("/workspace/out", Path(tmp) / "dl")
        rt.close()

    def test_output_read_write_and_download_size_caps(self) -> None:
        limits = CodewireRuntimeLimits(
            max_exec_output_bytes=40,
            max_read_file_bytes=10,
            max_write_file_bytes=12,
            max_download_total_bytes=15,
            max_download_files=2,
            max_dir_depth=2,
            truncate_exec_output=True,
        )
        rt = CodewireRuntime(
            sid="sec-caps",
            mode="bridge",
            image="python:3.12-slim",
            limits=limits,
            sandbox_cls=FakeSandbox,
        )
        import asyncio

        asyncio.run(rt.connect())

        # Output truncation cap.
        rt.sandbox.commands.next_result = FakeCommandResult(0, "A" * 200, "")
        res = rt.exec_command(["echo", "big"])
        self.assertTrue(res.truncated)
        self.assertLessEqual(len(res.stdout.encode("utf-8")), 40)

        # Strict mode raises OutputLimitExceededError.
        rt_strict = CodewireRuntime(
            sid="sec-caps-strict",
            mode="bridge",
            image="python:3.12-slim",
            limits=CodewireRuntimeLimits(max_exec_output_bytes=20, truncate_exec_output=False),
            sandbox_cls=FakeSandbox,
        )
        asyncio.run(rt_strict.connect())
        rt_strict.sandbox.commands.next_result = FakeCommandResult(0, "B" * 100, "")
        with self.assertRaises(OutputLimitExceededError):
            rt_strict.exec_command(["echo", "big"])
        rt_strict.close()

        # Write cap.
        err_obs = rt.write(FileWriteAction(path="too-big.txt", content="X" * 20))
        self.assertIsInstance(err_obs, ErrorObservation)
        self.assertIn("exceeds limit", err_obs.content)

        # Read cap via stat AND post-read TOCTOU guard.
        rt.sandbox.files.files["/workspace/large.txt"] = b"Y" * 50
        read_err = rt.read(FileReadAction(path="large.txt"))
        self.assertIsInstance(read_err, ErrorObservation)
        self.assertIn("exceeds limit", read_err.content)

        # Stat lies about size (reports 5), actual read returns 50 -> still blocked!
        rt.sandbox.files.stat_override["/workspace/large.txt"] = {
            "name": "large.txt",
            "is_dir": False,
            "is_symlink": False,
            "size": 5,
        }
        read_err2 = rt.read(FileReadAction(path="large.txt"))
        self.assertIsInstance(read_err2, ErrorObservation)
        self.assertIn("exceeds limit", read_err2.content)

        # Total download bytes cap across multiple small files.
        rt.sandbox.files.files["/workspace/batch/f1.txt"] = b"1234567890"
        rt.sandbox.files.files["/workspace/batch/f2.txt"] = b"1234567890"
        rt.sandbox.files.dirs.add("/workspace/batch")
        with self.assertRaises(OutputLimitExceededError):
            rt.copy_from("/workspace/batch")

        # User quoting passes safe argv without shell injection.
        rt.sandbox.commands.next_result = FakeCommandResult(0, "ok", "")
        rt.exec_command(["echo", "hello world; rm -rf /"], user="openhands")
        called = rt.sandbox.commands.calls[-1]["cmd"]
        self.assertEqual(called[:4], ["su", "-s", "/bin/sh", "openhands"])
        self.assertEqual(called[4], "-c")
        self.assertIn("'hello world; rm -rf /'", called[5])

        rt.close()

    def test_http_probe_and_executor_refuse_redirects_and_never_leak_session_key(self) -> None:
        import io
        import urllib.response
        from email.message import Message

        from codewire_openhands.runtime import (
            _NoRedirectHandler,
            _default_http_executor,
            _default_http_probe,
        )

        redirect_targets = [
            (301, "https://attacker.example/steal"),
            (302, "http://localhost:8080/admin"),
            (303, "http://p60000-sb_1.preview.codewire.test/alive"),
            (307, "https://internal.example/metadata"),
            (308, "http://127.0.0.1:9000/secret"),
        ]

        orig_build_opener = urllib.request.build_opener

        for status_code, location in redirect_targets:
            seen_requests: list[tuple[str, dict[str, str]]] = []

            def _make_redirect_response(req: urllib.request.Request) -> Any:
                seen_requests.append((req.full_url, dict(req.header_items())))
                hdrs = Message()
                hdrs["Location"] = location
                resp = urllib.response.addinfourl(
                    io.BytesIO(b"redirecting"),
                    hdrs,
                    req.full_url,
                    code=status_code,
                )
                resp.msg = "Found"
                return resp

            class MockHTTPHandler(urllib.request.HTTPHandler):
                def http_open(self, req: urllib.request.Request) -> Any:
                    return _make_redirect_response(req)

            class MockHTTPSHandler(urllib.request.HTTPSHandler):
                def https_open(self, req: urllib.request.Request) -> Any:
                    return _make_redirect_response(req)

            def patched_build_opener(*handlers: Any) -> urllib.request.OpenerDirector:
                # Preserve _NoRedirectHandler (and error handlers) while replacing network transport.
                return orig_build_opener(MockHTTPHandler(), MockHTTPSHandler(), *handlers)

            with mock.patch.object(urllib.request, "build_opener", side_effect=patched_build_opener):
                probe_status, _ = _default_http_probe(
                    "https://p60000-sb_1.preview.codewire.test/alive",
                    {"X-Session-API-Key": "super-secret-session-key"},
                    5.0,
                )
                self.assertEqual(probe_status, status_code)
                self.assertEqual(len(seen_requests), 1)
                self.assertEqual(seen_requests[0][0], "https://p60000-sb_1.preview.codewire.test/alive")

                seen_requests.clear()
                exec_status, _ = _default_http_executor(
                    "POST",
                    "https://p60000-sb_1.preview.codewire.test/execute_action",
                    {"action": {"command": "id"}},
                    {"X-Session-API-Key": "super-secret-session-key"},
                    5.0,
                    1024 * 1024,
                )
                self.assertEqual(exec_status, status_code)
                self.assertEqual(len(seen_requests), 1)
                self.assertEqual(
                    seen_requests[0][0],
                    "https://p60000-sb_1.preview.codewire.test/execute_action",
                )

        # Verify _NoRedirectHandler.redirect_request itself always refuses redirects.
        handler = _NoRedirectHandler()
        dummy_req = urllib.request.Request("https://p60000-sb_1.preview.codewire.test/alive")
        self.assertIsNone(
            handler.redirect_request(dummy_req, None, 302, "Found", {}, "https://attacker.example/")
        )

        # Verify runtime treats 302 on /alive as unhealthy and 302 on /execute_action as ErrorObservation.
        rt = CodewireRuntime(
            sid="sec-redirect",
            mode="action_server",
            image="runtime:test",
            alive_poll_interval=0.001,
            sandbox_cls=FakeSandbox,
            http_probe=lambda url, h, t: (200, b"ok"),
            http_executor=lambda m, u, b, h, t, mx: (302, "redirecting"),
        )
        import asyncio

        asyncio.run(rt.connect())
        rt._http_probe = lambda url, h, t: (302, b"redirecting")
        with self.assertRaises(AgentRuntimeDisconnectedError):
            rt.check_if_alive()

        obs = rt.run(CmdRunAction(command="echo hi"))
        self.assertIsInstance(obs, ErrorObservation)
        self.assertIn("Refused HTTP redirect", obs.content)
        rt.close()

    def test_copy_from_and_download_dir_refuse_root_and_ancestor_directory_symlinks(self) -> None:
        rt = CodewireRuntime(
            sid="sec-root-symlink",
            mode="bridge",
            image="python:3.12-slim",
            restrict_paths_to_workspace=True,
            sandbox_cls=FakeSandbox,
        )
        import asyncio

        asyncio.run(rt.connect())

        # Root target is a symlink to a directory (is_dir=True, is_symlink=True).
        rt.sandbox.files.dirs.add("/workspace/escape_dir")
        rt.sandbox.files.files["/workspace/escape_dir/secret.txt"] = b"leaked"
        rt.sandbox.files.stat_override["/workspace/escape_dir"] = {
            "name": "escape_dir",
            "is_dir": True,
            "is_symlink": True,
            "size": 0,
        }

        with mock.patch.object(
            rt.sandbox.files,
            "list",
            side_effect=AssertionError("files.list must not be called on a root symlink"),
        ):
            with self.assertRaisesRegex(ValueError, "remote symlink"):
                rt.copy_from("/workspace/escape_dir")
            with tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "out"
                with self.assertRaisesRegex(ValueError, "remote symlink"):
                    rt.download_dir("/workspace/escape_dir", target)
                self.assertFalse(target.exists())

        # Intermediate workspace directory symlink (/workspace/escape_dir/sub) is also refused.
        rt.sandbox.files.dirs.add("/workspace/escape_dir/sub")
        rt.sandbox.files.stat_override["/workspace/escape_dir/sub"] = {
            "name": "sub",
            "is_dir": True,
            "is_symlink": False,
            "size": 0,
        }
        with self.assertRaisesRegex(ValueError, "traverse remote symlink"):
            rt.copy_from("/workspace/escape_dir/sub")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "traverse remote symlink"):
                rt.download_dir("/workspace/escape_dir/sub", Path(tmp) / "sub_out")

        # Non-directory passed to download_dir raises NotADirectoryError before creating target.
        rt.sandbox.files.write("/workspace/plain.txt", b"hello")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "not_a_dir"
            with self.assertRaises(NotADirectoryError):
                rt.download_dir("/workspace/plain.txt", target)
            self.assertFalse(target.exists())

        rt.close()

    def test_pause_stop_waits_for_stopped_and_close_ignores_409_destroying(self) -> None:
        import asyncio

        rt = CodewireRuntime(
            sid="stop-wait",
            mode="bridge",
            pause_mode="stop",
            image="python:3.12-slim",
            wait_timeout=5.0,
            sandbox_cls=FakeSandbox,
        )
        asyncio.run(rt.connect())
        sb = FakeSandbox.instances[rt.sandbox_id]
        sb.async_stop = True
        sb.refresh_states = ["running", "stopping", "stopped"]

        rt.pause()
        self.assertEqual(sb.state, "stopped")
        self.assertEqual(sb.refresh_calls, 3)

        # Resume also waits if an external async stop is still transitioning.
        sb.state = "stopping"
        sb.refresh_states = ["stopped"]
        rt.resume()
        self.assertEqual(sb.refresh_calls, 4)
        self.assertEqual(sb.started_calls, 1)

        # Close treats 409 destruction-in-progress as idempotent.
        sb.delete_error = FakeCodewireError(409, "environment destruction is in progress")
        rt.close()
        self.assertTrue(sb.closed)


class RealOpenHandsCompatTests(OfflineGuardTestCase):
    def test_subclasses_real_action_execution_client_and_registers_when_installed(self) -> None:
        oh_mod = types.ModuleType("openhands")
        oh_runtime = types.ModuleType("openhands.runtime")
        oh_runtime.RUNTIME_CLS_MAP = {}
        oh_impl = types.ModuleType("openhands.runtime.impl")
        oh_ae = types.ModuleType("openhands.runtime.impl.action_execution")
        oh_ae_client = types.ModuleType("openhands.runtime.impl.action_execution.action_execution_client")

        class StubActionExecutionClient:
            def __init__(self, config=None, event_stream=None, sid="default", **kwargs) -> None:
                self.config = config
                self.event_stream = event_stream
                self.sid = sid
                self.super_init_called = True

            def setup_initial_env(self) -> None:
                self.initial_env_called = True

            def close(self) -> None:
                self.super_closed = True

        oh_ae_client.ActionExecutionClient = StubActionExecutionClient

        injected = {
            "openhands": oh_mod,
            "openhands.runtime": oh_runtime,
            "openhands.runtime.impl": oh_impl,
            "openhands.runtime.impl.action_execution": oh_ae,
            "openhands.runtime.impl.action_execution.action_execution_client": oh_ae_client,
        }
        saved_modules = {
            name: sys.modules.get(name)
            for name in ("codewire_openhands._compat", "codewire_openhands.runtime")
        }
        with mock.patch.dict(sys.modules, injected):
            sys.modules.pop("codewire_openhands._compat", None)
            sys.modules.pop("codewire_openhands.runtime", None)
            try:
                ccompat = importlib.import_module("codewire_openhands._compat")
                cruntime = importlib.import_module("codewire_openhands.runtime")
                self.assertTrue(ccompat.OPENHANDS_INSTALLED)
                self.assertTrue(issubclass(cruntime.CodewireRuntime, StubActionExecutionClient))
                ccompat.register_with_openhands(cruntime.CodewireRuntime)
                self.assertIs(oh_runtime.RUNTIME_CLS_MAP["codewire"], cruntime.CodewireRuntime)

                inst = cruntime.CodewireRuntime(
                    sid="compat-1",
                    mode="bridge",
                    image="python:3.12-slim",
                    sandbox_cls=FakeSandbox,
                )
                self.assertTrue(inst.super_init_called)
            finally:
                for name, mod in saved_modules.items():
                    if mod is not None:
                        sys.modules[name] = mod

        self.assertFalse(compat.OPENHANDS_INSTALLED)
        register_with_openhands()
        self.assertIs(compat._FALLBACK_RUNTIME_REGISTRY["codewire"], CodewireRuntime)


if __name__ == "__main__":
    unittest.main()
