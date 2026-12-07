"""OpenHands remote sandbox runtime backed by Codewire isolated microVMs."""

from __future__ import annotations

import asyncio
import difflib
import inspect
import json
import logging
import os
import posixpath
import secrets
import shlex
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codewire_openhands._compat import (
    OPENHANDS_INSTALLED,
    ActionExecutionClient,
    AgentRuntimeDisconnectedError,
    AgentRuntimeTimeoutError,
    AgentRuntimeUnavailableError,
    CmdOutputObservation,
    CmdRunAction,
    CodewireRuntimeError,
    ErrorObservation,
    FileEditAction,
    FileEditObservation,
    FileReadAction,
    FileReadObservation,
    FileWriteAction,
    FileWriteObservation,
    OutputLimitExceededError,
    get_openhands_startup_command,
    is_destroying_error,
    is_not_found_error,
    is_permission_denied_error,
    is_timeout_error,
    load_codewire_sandbox_cls,
)
from codewire_openhands._security import (
    ensure_local_subpath_safe,
    join_remote_path,
    resolve_sandbox_path,
    truncate_utf8,
    validate_entry_name,
    validate_env_vars,
    validate_http_url,
    validate_plugin_name,
    validate_port,
    validate_user,
)
from codewire_openhands.config import (
    CodewireRuntimeConfig,
    CodewireRuntimeLimits,
    PauseMode,
    RuntimeMode,
)

logger = logging.getLogger(__name__)

# Stay comfortably under Codewire FileService.WriteFiles limits (1,000 files / 16 MiB).
_WRITE_MANY_MAX_FILES = 500
_WRITE_MANY_MAX_BYTES = 12 * 1024 * 1024
_ALIVE_BODY_MAX_BYTES = 64 * 1024
_TERMINAL_SESSION_STATES = frozenset({"exited", "stopped", "failed", "interrupted"})

HttpProbeFn = Callable[[str, Mapping[str, str], float], tuple[int, bytes]]
HttpExecutorFn = Callable[
    [str, str, Mapping[str, Any] | None, Mapping[str, str], float, int],
    tuple[int, Any],
]


@dataclass(frozen=True)
class ExecCommandResult:
    """Result of a direct Codewire SDK command execution."""

    exit_code: int
    stdout: str
    stderr: str
    truncated: bool = False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects from the sandbox action execution server.

    Prevents cross-origin ``X-Session-API-Key`` / ``Authorization`` header
    leakage, HTTPS-to-HTTP downgrades, host-side SSRF, and 302->200 false
    ``/alive`` positives.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _default_http_probe(
    url: str,
    headers: Mapping[str, str],
    timeout: float,
) -> tuple[int, bytes]:
    safe_url = validate_http_url(url)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    request = urllib.request.Request(safe_url, headers=dict(headers), method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            status = getattr(response, "status", response.getcode())
            body = response.read(_ALIVE_BODY_MAX_BYTES)
            return int(status), body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(_ALIVE_BODY_MAX_BYTES) if hasattr(exc, "read") else b""
            return int(exc.code), body
        finally:
            exc.close()


def _default_http_executor(
    method: str,
    url: str,
    json_body: Mapping[str, Any] | None,
    headers: Mapping[str, str],
    timeout: float,
    max_response_bytes: int,
) -> tuple[int, Any]:
    safe_url = validate_http_url(url)
    req_headers = dict(headers)
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    request = urllib.request.Request(safe_url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(request, timeout=timeout) as response:
            status = int(getattr(response, "status", response.getcode()))
            raw = response.read(max_response_bytes + 1)
    except urllib.error.HTTPError as exc:
        try:
            status = int(exc.code)
            raw = exc.read(max_response_bytes + 1) if hasattr(exc, "read") else b""
        finally:
            exc.close()

    if len(raw) > max_response_bytes:
        raise OutputLimitExceededError(
            f"Action execution server response exceeded limit of {max_response_bytes} bytes"
        )
    if not raw:
        return status, {}
    try:
        return status, json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return status, raw.decode("utf-8", errors="replace")


def _extract_plugin_names(plugins: Sequence[Any] | None) -> list[str]:
    names: list[str] = []
    if not plugins:
        return names
    for item in plugins:
        raw_name = item if isinstance(item, str) else getattr(item, "name", None)
        if raw_name is None:
            raise ValueError(f"Unsupported plugin requirement object: {item!r}")
        names.append(validate_plugin_name(str(raw_name)))
    return names


def _call_super_init(
    instance: Any,
    base_cls: type[Any],
    kwargs: dict[str, Any],
) -> None:
    """Forward only parameters accepted by ``ActionExecutionClient.__init__`` across OpenHands versions."""
    sig = inspect.signature(base_cls.__init__)
    params = sig.parameters
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if accepts_var_kw:
        base_cls.__init__(instance, **kwargs)
        return
    filtered = {k: v for k, v in kwargs.items() if k in params and k != "self"}
    base_cls.__init__(instance, **filtered)


class CodewireRuntime(ActionExecutionClient):
    """Run OpenHands coding-agent sessions on Codewire hardware-isolated microVMs.

    Supports two execution modes:

    - ``action_server`` (default): boots a Codewire microVM, starts OpenHands's
      ``action_execution_server`` as a durable Codewire background session,
      exposes its port through Codewire preview URLs, verifies ``/alive``, and
      routes OpenHands actions over authenticated HTTP (``X-Session-API-Key``).
    - ``bridge``: boots any standard Codewire image, preset, or snapshot and
      executes shell commands and file read/write/edit/transfer operations
      directly through ``libs/sdk-python`` (ConnectRPC) without requiring the
      in-guest OpenHands Python action server.
    """

    def __init__(
        self,
        config: Any = None,
        event_stream: Any = None,
        llm_registry: Any = None,
        sid: str = "default",
        plugins: list[Any] | None = None,
        env_vars: dict[str, str] | None = None,
        status_callback: Any = None,
        attach_to_existing: bool = False,
        headless_mode: bool = True,
        user_id: str | None = None,
        git_provider_tokens: Any = None,
        vcs_provider_tokens: Any = None,
        *,
        runtime_config: CodewireRuntimeConfig | None = None,
        mode: RuntimeMode | None = None,
        pause_mode: PauseMode | None = None,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        snapshot: str | None = None,
        sandbox_id: str | None = None,
        name: str | None = None,
        working_directory: str | None = None,
        username: str | None = None,
        sandbox_user_id: int | None = None,
        action_execution_server_port: int | None = None,
        action_execution_server_cmd: Sequence[str] | None = None,
        vscode_port: int | None = None,
        enable_vscode: bool | None = None,
        app_ports: Sequence[int] | None = None,
        port_access: str | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        profile: str | None = None,
        network: str | None = None,
        timeout: int | None = None,
        wait_timeout: float | None = None,
        alive_timeout: float | None = None,
        alive_poll_interval: float | None = None,
        keep_runtime_alive: bool | None = None,
        restrict_paths_to_workspace: bool | None = None,
        limits: CodewireRuntimeLimits | None = None,
        session_api_key: str | None = None,
        api_key: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        client: Any | None = None,
        sandbox_cls: Any | None = None,
        http_probe: HttpProbeFn | None = None,
        http_executor: HttpExecutorFn | None = None,
        **kwargs: Any,
    ) -> None:
        self._runtime_config = runtime_config or CodewireRuntimeConfig.resolve(
            openhands_config=config,
            sid=sid,
            mode=mode,
            pause_mode=pause_mode,
            image=image,
            preset=preset,
            preset_id=preset_id,
            snapshot=snapshot,
            sandbox_id=sandbox_id,
            name=name,
            working_directory=working_directory,
            username=username,
            user_id=sandbox_user_id,
            action_execution_server_port=action_execution_server_port,
            action_execution_server_cmd=action_execution_server_cmd,
            vscode_port=vscode_port,
            enable_vscode=enable_vscode,
            app_ports=app_ports,
            port_access=port_access,
            env=env_vars,
            resources=resources,
            labels=labels,
            network_policy=network_policy,
            isolation_tier=isolation_tier,
            visibility=visibility,
            profile=profile,
            network=network,
            timeout=timeout,
            wait_timeout=wait_timeout,
            alive_timeout=alive_timeout,
            alive_poll_interval=alive_poll_interval,
            keep_runtime_alive=keep_runtime_alive,
            restrict_paths_to_workspace=restrict_paths_to_workspace,
            limits=limits,
            api_key=api_key,
            organization_id=organization_id,
            api_url=api_url,
            attach_to_existing=attach_to_existing,
        )

        # Validate plugins up front before super().__init__ or provisioning.
        self._plugin_names = _extract_plugin_names(plugins)

        super_kwargs: dict[str, Any] = {
            "config": config,
            "event_stream": event_stream,
            "llm_registry": llm_registry,
            "sid": sid,
            "plugins": plugins,
            "env_vars": dict(self._runtime_config.env),
            "status_callback": status_callback,
            "attach_to_existing": attach_to_existing,
            "headless_mode": headless_mode,
            "user_id": user_id,
            "git_provider_tokens": git_provider_tokens,
            "vcs_provider_tokens": vcs_provider_tokens,
            **kwargs,
        }
        _call_super_init(self, ActionExecutionClient, super_kwargs)

        # Ensure consistent attributes even when running under a minimal OpenHands stub.
        self.sid = str(sid)
        self.plugins = list(plugins) if plugins else []
        self.attach_to_existing = bool(attach_to_existing)
        self.status_callback = status_callback
        self.api_url: str = ""
        self.session_api_key: str | None = session_api_key
        self.runtime_initialized: bool = False

        self._client = client
        self._sandbox_cls = sandbox_cls
        self._http_probe: HttpProbeFn = http_probe or _default_http_probe
        self._http_executor: HttpExecutorFn = http_executor or _default_http_executor

        self._sandbox: Any | None = None
        self._created_sandbox: bool = False
        self._action_server_handle: Any | None = None
        self._vscode_url: str | None = None
        self._web_hosts: dict[str, int] = {}
        self._runtime_env: dict[str, str] = dict(self._runtime_config.env)
        self._paused: bool = False
        self._paused_via: PauseMode | None = None
        self._closed: bool = False

    @classmethod
    def from_snapshot(
        cls,
        snapshot_id: str,
        *,
        sid: str = "default",
        **kwargs: Any,
    ) -> CodewireRuntime:
        """Create a ``CodewireRuntime`` configured to boot from a Codewire snapshot."""
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            raise ValueError("snapshot_id must be a non-empty string")
        return cls(sid=sid, snapshot=snapshot_id.strip(), **kwargs)

    @property
    def runtime_config(self) -> CodewireRuntimeConfig:
        """Resolved Codewire provisioning and execution configuration."""
        return self._runtime_config

    @property
    def sandbox(self) -> Any:
        """Active ``codewire.Sandbox`` handle."""
        if self._sandbox is None:
            raise AgentRuntimeDisconnectedError(
                "Codewire sandbox is not connected; call connect() first"
            )
        return self._sandbox

    @property
    def sandbox_id(self) -> str | None:
        """ID of the active Codewire sandbox, or ``None`` when disconnected."""
        if self._sandbox is not None:
            return str(self._sandbox.id)
        return self._runtime_config.sandbox_id

    @property
    def is_paused(self) -> bool:
        """True while the sandbox is paused/suspended."""
        return self._paused

    @property
    def vscode_url(self) -> str | None:
        """Preview URL for an exposed VS Code server port, if configured."""
        return self._vscode_url

    @property
    def web_hosts(self) -> dict[str, int]:
        """Mapping of Codewire preview URLs to guest container ports."""
        return dict(self._web_hosts)

    @property
    def action_server_session_id(self) -> str | None:
        """Codewire durable session ID for the action execution server, if running."""
        if self._action_server_handle is None:
            return None
        return getattr(self._action_server_handle, "session_id", None)

    def _get_sandbox_cls(self) -> Any:
        return self._sandbox_cls if self._sandbox_cls is not None else load_codewire_sandbox_cls()

    def _auth_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {}
        if self._client is not None:
            kwargs["client"] = self._client
        if self._runtime_config.api_key is not None:
            kwargs["api_key"] = self._runtime_config.api_key
        if self._runtime_config.organization_id is not None:
            kwargs["organization_id"] = self._runtime_config.organization_id
        if self._runtime_config.api_url is not None:
            kwargs["api_url"] = self._runtime_config.api_url
        return kwargs

    def _action_server_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.session_api_key:
            headers["X-Session-API-Key"] = self.session_api_key
        return headers

    def _emit_status(self, message: str) -> None:
        if callable(self.status_callback):
            try:
                self.status_callback("info", "STATUS$STARTING_RUNTIME", message)
            except TypeError:
                self.status_callback(message)

    def _build_action_server_command(self) -> list[str]:
        if self._runtime_config.action_execution_server_cmd is not None:
            return list(self._runtime_config.action_execution_server_cmd)

        if (
            get_openhands_startup_command is not None
            and self.config is not None
            and hasattr(self.config, "sandbox")
        ):
            try:
                cmd = get_openhands_startup_command(
                    server_port=self._runtime_config.action_execution_server_port,
                    plugins=self.plugins,
                    app_config=self.config,
                )
                if isinstance(cmd, Sequence) and not isinstance(cmd, (str, bytes)) and cmd:
                    return [str(part) for part in cmd]
            except Exception as exc:
                logger.debug("Falling back to default action_execution_server argv: %s", exc)

        cmd = [
            "python3",
            "-u",
            "-m",
            "openhands.runtime.action_execution_server",
            str(self._runtime_config.action_execution_server_port),
            "--working-dir",
            self._runtime_config.working_directory,
        ]
        if self._plugin_names:
            cmd.extend(["--plugins", *self._plugin_names])
        if self._runtime_config.username:
            cmd.extend(["--username", self._runtime_config.username])
        if self._runtime_config.user_id is not None:
            cmd.extend(["--user-id", str(self._runtime_config.user_id)])
        return cmd

    def _attach_sandbox_sync(self) -> Any:
        sandbox_cls = self._get_sandbox_cls()
        auth_kwargs = self._auth_kwargs()
        target_id = self._runtime_config.sandbox_id

        if target_id:
            try:
                sandbox = sandbox_cls.get(target_id, **auth_kwargs)
            except Exception as exc:
                if is_not_found_error(exc):
                    raise AgentRuntimeUnavailableError(
                        f"Codewire sandbox {target_id!r} was not found"
                    ) from exc
                raise
        else:
            matches = sandbox_cls.list(
                labels={"integration": "openhands", "openhands.sid": self.sid},
                **auth_kwargs,
            )
            if not matches:
                raise AgentRuntimeUnavailableError(
                    f"No existing Codewire sandbox found for OpenHands sid={self.sid!r}"
                )
            sandbox = matches[0]

        state = str(getattr(sandbox, "state", "") or "").lower()
        if state == "suspended":
            env_obj = getattr(sandbox, "environment", None)
            if env_obj is not None and callable(getattr(env_obj, "resume", None)):
                env_obj.resume()
            else:
                sandbox.start()
            sandbox.wait_ready(timeout=self._runtime_config.wait_timeout)
        elif state in {"stopped", "paused"}:
            sandbox.start()
            sandbox.wait_ready(timeout=self._runtime_config.wait_timeout)
        return sandbox

    def _create_sandbox_sync(self) -> Any:
        sandbox_cls = self._get_sandbox_cls()
        create_kwargs = self._runtime_config.to_sandbox_create_kwargs()
        if self._client is not None:
            create_kwargs["client"] = self._client
        return sandbox_cls.create(**create_kwargs)

    def _expose_configured_ports_sync(self, sandbox: Any) -> None:
        access = self._runtime_config.port_access
        if self._runtime_config.mode == "action_server":
            raw_url = sandbox.ports.url(
                self._runtime_config.action_execution_server_port,
                access=access,
                label="openhands-action-server",
            )
            self.api_url = validate_http_url(raw_url)

        if self._runtime_config.vscode_port is not None:
            raw_vscode = sandbox.ports.url(
                self._runtime_config.vscode_port,
                access=access,
                label="openhands-vscode",
            )
            self._vscode_url = validate_http_url(raw_vscode)

        for port in self._runtime_config.app_ports:
            raw_app_url = sandbox.ports.url(
                port,
                access=access,
                label=f"openhands-app-{port}",
            )
            self._web_hosts[validate_http_url(raw_app_url)] = port

    def _launch_action_server_sync(self, sandbox: Any) -> Any:
        if not self.session_api_key:
            self.session_api_key = secrets.token_urlsafe(32)

        # Pass SESSION_API_KEY via environment rather than CLI argv so it stays out of ps/cmdline.
        server_env = dict(self._runtime_env)
        server_env["SESSION_API_KEY"] = self.session_api_key
        server_env.setdefault("OPENHANDS_ACTION_SERVER_PORT", str(self._runtime_config.action_execution_server_port))

        argv = self._build_action_server_command()
        return sandbox.commands.run(
            argv,
            cwd=self._runtime_config.working_directory,
            env=server_env,
            background=True,
        )

    def _read_handle_output_snippet(self, handle: Any, max_bytes: int = 4096) -> str:
        read_output = getattr(handle, "read_output", None)
        if not callable(read_output):
            return ""
        try:
            page = read_output(offset=0, allow_history_gap=True)
            chunks = getattr(page, "chunks", ()) or ()
            combined = "".join(str(getattr(chunk, "text", "")) for chunk in chunks)
            snippet, _ = truncate_utf8(combined.strip(), max_bytes)
            return snippet
        except Exception:
            return ""

    def _probe_alive_once_sync(self) -> tuple[bool, str]:
        if self._runtime_config.mode == "bridge":
            sandbox = self.sandbox
            state = str(getattr(sandbox, "state", "running") or "").lower()
            if state in {"stopped", "suspended", "destroyed", "error"}:
                return False, f"sandbox state is {state!r}"
            result = sandbox.commands.run(
                ["true"],
                cwd=self._runtime_config.working_directory,
                timeout=min(10.0, self._runtime_config.alive_timeout),
            )
            if result.exit_code != 0:
                return False, f"bridge health command exited {result.exit_code}"
            return True, "ok"

        if not self.api_url:
            return False, "action execution server URL is not configured"

        alive_url = f"{self.api_url}/alive"
        timeout = min(5.0, self._runtime_config.alive_timeout)
        try:
            status, body = self._http_probe(alive_url, self._action_server_headers(), timeout)
        except Exception as exc:
            return False, str(exc)

        if 200 <= status < 300:
            return True, "ok"
        detail, _ = truncate_utf8(body.decode("utf-8", errors="replace").strip(), 512)
        return False, f"HTTP {status}: {detail}" if detail else f"HTTP {status}"

    def _wait_until_alive_sync(self) -> None:
        deadline = time.monotonic() + self._runtime_config.alive_timeout
        last_reason = "no response yet"

        while True:
            handle = self._action_server_handle
            if handle is not None and callable(getattr(handle, "status", None)):
                session = handle.status()
                state = str(getattr(session, "state", "") or "").lower()
                if state in _TERMINAL_SESSION_STATES:
                    exit_code = getattr(session, "exit_code", None)
                    snippet = self._read_handle_output_snippet(handle)
                    detail = f" (output: {snippet})" if snippet else ""
                    raise AgentRuntimeUnavailableError(
                        f"OpenHands action execution server exited prematurely with "
                        f"state={state!r}, exit_code={exit_code!r}{detail}"
                    )

            ok, reason = self._probe_alive_once_sync()
            if ok:
                return
            last_reason = reason

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AgentRuntimeTimeoutError(
                    f"Codewire runtime did not become alive within "
                    f"{self._runtime_config.alive_timeout}s (last status: {last_reason})"
                )
            time.sleep(min(self._runtime_config.alive_poll_interval, remaining))

    def _cleanup_failed_init_sync(self, sandbox: Any, *, created_here: bool) -> None:
        handle = self._action_server_handle
        self._action_server_handle = None
        if handle is not None and callable(getattr(handle, "kill", None)):
            try:
                handle.kill()
            except Exception as exc:
                logger.debug("Ignoring error stopping action server during failed init cleanup: %s", exc)

        self._sandbox = None
        self._created_sandbox = False
        self.api_url = ""
        self._vscode_url = None
        self._web_hosts.clear()
        self.runtime_initialized = False

        try:
            if created_here and not self._runtime_config.keep_runtime_alive:
                try:
                    sandbox.delete()
                except Exception as exc:
                    if not is_not_found_error(exc):
                        logger.warning("Failed to delete partially initialized sandbox %s: %s", getattr(sandbox, "id", "?"), exc)
        finally:
            close = getattr(sandbox, "close", None)
            if callable(close):
                try:
                    close()
                except Exception as exc:
                    logger.debug("Ignoring error closing sandbox transport during cleanup: %s", exc)

    def _connect_sync(self) -> None:
        if self._sandbox is not None and self.runtime_initialized:
            return

        self._closed = False
        self._emit_status("Provisioning Codewire microVM sandbox...")
        if self.attach_to_existing or self._runtime_config.sandbox_id:
            sandbox = self._attach_sandbox_sync()
            created_here = False
        else:
            sandbox = self._create_sandbox_sync()
            created_here = True

        self._sandbox = sandbox
        self._created_sandbox = created_here

        try:
            self._expose_configured_ports_sync(sandbox)
            if self._runtime_config.mode == "action_server":
                already_alive = False
                if not created_here:
                    already_alive, _ = self._probe_alive_once_sync()
                if not already_alive:
                    self._emit_status("Starting OpenHands action execution server in Codewire sandbox...")
                    self._action_server_handle = self._launch_action_server_sync(sandbox)
                self._wait_until_alive_sync()
            else:
                sandbox.files.make_dir(self._runtime_config.working_directory)
                self._wait_until_alive_sync()

            if OPENHANDS_INSTALLED and self._runtime_config.mode == "action_server":
                setup = getattr(super(), "setup_initial_env", None)
                if callable(setup):
                    setup()

            self._paused = False
            self._paused_via = None
            self.runtime_initialized = True
        except BaseException:
            self._cleanup_failed_init_sync(sandbox, created_here=created_here)
            raise

    async def connect(self) -> None:
        """Provision or attach to the Codewire sandbox and wait until it is ready."""
        await asyncio.to_thread(self._connect_sync)

    def check_if_alive(self) -> None:
        """Verify that the sandbox and action execution server (or bridge) are responsive."""
        ok, reason = self._probe_alive_once_sync()
        if not ok:
            raise AgentRuntimeDisconnectedError(f"Codewire runtime is not alive: {reason}")

    def _is_sandbox_stopping(self, sandbox: Any) -> bool:
        state = str(getattr(sandbox, "state", "") or "").lower()
        if state == "stopping":
            return True
        if state == "running":
            env_obj = getattr(sandbox, "environment", None)
            desired = str(getattr(env_obj, "desired_state", "") or "").lower()
            return desired == "stopped"
        return False

    def _wait_until_stopped_sync(self, sandbox: Any) -> None:
        refresh = getattr(sandbox, "refresh", None)
        if not callable(refresh):
            return
        deadline = time.monotonic() + self._runtime_config.wait_timeout
        while self._is_sandbox_stopping(sandbox):
            if time.monotonic() >= deadline:
                raise AgentRuntimeTimeoutError(
                    f"Codewire sandbox {getattr(sandbox, 'id', '')} did not finish stopping "
                    f"within {self._runtime_config.wait_timeout}s"
                )
            refresh()
            if self._is_sandbox_stopping(sandbox):
                time.sleep(min(0.25, max(0.01, deadline - time.monotonic())))

    def pause(self) -> None:
        """Suspend (or stop) the active Codewire sandbox cleanly."""
        sandbox = self.sandbox
        if self._paused:
            return

        env_obj = getattr(sandbox, "environment", None)
        if (
            self._runtime_config.pause_mode == "suspend"
            and env_obj is not None
            and callable(getattr(env_obj, "suspend", None))
        ):
            env_obj.suspend()
            self._paused_via = "suspend"
        else:
            sandbox.stop()
            if str(getattr(sandbox, "state", "") or "").lower() != "stopped":
                refresh = getattr(sandbox, "refresh", None)
                if callable(refresh):
                    refresh()
                    self._wait_until_stopped_sync(sandbox)
            self._paused_via = "stop"
        self._paused = True

    async def apause(self) -> None:
        """Async wrapper around :meth:`pause`."""
        await asyncio.to_thread(self.pause)

    def resume(self) -> None:
        """Resume a paused Codewire sandbox and verify action server / bridge readiness."""
        sandbox = self.sandbox
        env_obj = getattr(sandbox, "environment", None)

        if self._is_sandbox_stopping(sandbox):
            self._wait_until_stopped_sync(sandbox)

        state = str(getattr(sandbox, "state", "") or "").lower()
        should_resume = (
            self._paused_via == "suspend"
            or state == "suspended"
        ) and env_obj is not None and callable(getattr(env_obj, "resume", None))

        if should_resume:
            env_obj.resume()
        else:
            sandbox.start()

        sandbox.wait_ready(timeout=self._runtime_config.wait_timeout)
        self._paused = False
        self._paused_via = None

        if self._runtime_config.mode == "action_server":
            ok, _ = self._probe_alive_once_sync()
            if not ok:
                # A cold stop/start clears guest RAM; relaunch the action execution server.
                self._action_server_handle = self._launch_action_server_sync(sandbox)
            self._wait_until_alive_sync()
        else:
            self._wait_until_alive_sync()

    async def aresume(self) -> None:
        """Async wrapper around :meth:`resume`."""
        await asyncio.to_thread(self.resume)

    def snapshot(self, name: str | None = None) -> Any:
        """Capture a hosted Codewire snapshot of the active sandbox."""
        sandbox = self.sandbox
        return sandbox.snapshot(name)

    async def asnapshot(self, name: str | None = None) -> Any:
        """Async wrapper around :meth:`snapshot`."""
        return await asyncio.to_thread(self.snapshot, name)

    def extend_timeout(self, seconds: int) -> None:
        """Extend the sandbox TTL by ``seconds``."""
        if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds <= 0:
            raise ValueError(f"seconds must be a positive integer, got {seconds!r}")
        self.sandbox.set_timeout(seconds)

    def expose_port(
        self,
        port: int,
        *,
        label: str | None = None,
        access: str | None = None,
    ) -> str:
        """Expose an additional guest TCP port and record it in ``web_hosts``."""
        valid_port = validate_port(port)
        effective_access = access or self._runtime_config.port_access
        if effective_access not in {"public", "org_members", "creator"}:
            raise ValueError(f"Invalid port access level: {effective_access!r}")
        url = validate_http_url(
            self.sandbox.ports.url(
                valid_port,
                access=effective_access,
                label=label or f"openhands-port-{valid_port}",
            )
        )
        self._web_hosts[url] = valid_port
        return url

    def close(self) -> None:
        """Tear down the Codewire sandbox (unless kept alive/attached) and release handles."""
        if self._closed and self._sandbox is None:
            return
        self._closed = True

        sandbox = self._sandbox
        created_here = self._created_sandbox
        handle = self._action_server_handle

        self._sandbox = None
        self._created_sandbox = False
        self._action_server_handle = None
        self.runtime_initialized = False
        self._paused = False
        self._paused_via = None
        self.api_url = ""
        self._vscode_url = None
        self._web_hosts.clear()

        try:
            super_close = getattr(super(), "close", None)
            if callable(super_close):
                super_close()
        except Exception as exc:
            logger.debug("Ignoring base runtime close error: %s", exc)

        if sandbox is None:
            return

        should_delete = created_here and not self._runtime_config.keep_runtime_alive

        try:
            if handle is not None and should_delete and callable(getattr(handle, "kill", None)):
                try:
                    handle.kill()
                except Exception as exc:
                    logger.debug("Ignoring error stopping action server session on close: %s", exc)

            if should_delete:
                try:
                    sandbox.delete()
                except Exception as exc:
                    if not is_not_found_error(exc) and not is_destroying_error(exc):
                        raise
        finally:
            close_fn = getattr(sandbox, "close", None)
            if callable(close_fn):
                close_fn()

    async def aclose(self) -> None:
        """Async wrapper around :meth:`close`."""
        await asyncio.to_thread(self.close)

    def __enter__(self) -> CodewireRuntime:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    async def __aenter__(self) -> CodewireRuntime:
        await self.connect()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    def add_env_vars(self, env_vars: dict[str, str]) -> None:
        """Validate and add environment variables to the active runtime."""
        validated = validate_env_vars(env_vars)
        if not validated:
            return
        self._runtime_env.update(validated)
        if hasattr(self, "env_vars") and isinstance(self.env_vars, dict):
            self.env_vars.update(validated)

        if self._runtime_config.mode == "action_server" and self.runtime_initialized:
            if OPENHANDS_INSTALLED:
                super_add = getattr(super(), "add_env_vars", None)
                if callable(super_add):
                    super_add(validated)
                    return
            # Export via action server using safe POSIX shell quoting.
            exports = " && ".join(
                f"export {key}={shlex.quote(val)}" for key, val in validated.items()
            )
            self._send_http_action(CmdRunAction(command=exports, hidden=True))

    def _send_http_action(self, action: Any) -> Any:
        if not self.api_url:
            raise AgentRuntimeDisconnectedError(
                "Action execution server URL is unavailable; call connect() first"
            )
        payload = self._serialize_action(action)
        action_timeout = getattr(action, "timeout", None)
        timeout = float(action_timeout) if isinstance(action_timeout, (int, float)) and action_timeout > 0 else 120.0
        status, body = self._http_executor(
            "POST",
            f"{self.api_url}/execute_action",
            {"action": payload},
            self._action_server_headers(),
            timeout,
            self._runtime_config.limits.max_http_response_bytes,
        )
        if 300 <= status < 400:
            return ErrorObservation(
                content=f"Refused HTTP redirect (HTTP {status}) from action execution server"
            )
        if not (200 <= status < 300):
            detail = body.get("detail", body) if isinstance(body, dict) else body
            return ErrorObservation(content=f"Action execution server error (HTTP {status}): {detail}")
        return self._deserialize_observation(action, body)

    def _serialize_action(self, action: Any) -> dict[str, Any]:
        if isinstance(action, Mapping):
            return dict(action)
        if hasattr(action, "model_dump") and callable(action.model_dump):
            return dict(action.model_dump())
        if hasattr(action, "__dict__"):
            data = {k: v for k, v in vars(action).items() if not k.startswith("_")}
            data.setdefault("action", type(action).__name__)
            return data
        raise TypeError(f"Unsupported OpenHands action object: {action!r}")

    def _deserialize_observation(self, action: Any, body: Any) -> Any:
        if not isinstance(body, Mapping):
            return CmdOutputObservation(content=str(body), command=str(getattr(action, "command", "")))

        obs_type = str(body.get("observation", "")).lower()
        extras = body.get("extras") if isinstance(body.get("extras"), Mapping) else {}
        content = str(body.get("content", body.get("message", "")))

        if obs_type == "error" or body.get("error"):
            return ErrorObservation(content=content or str(body.get("error", "Unknown error")))
        if obs_type == "read" or isinstance(action, FileReadAction):
            return FileReadObservation(
                content=content,
                path=str(extras.get("path", body.get("path", getattr(action, "path", "")))),
            )
        if obs_type == "write" or isinstance(action, FileWriteAction):
            return FileWriteObservation(
                content=content,
                path=str(extras.get("path", body.get("path", getattr(action, "path", "")))),
            )
        if obs_type == "edit" or isinstance(action, FileEditAction):
            return FileEditObservation(
                content=content,
                path=str(extras.get("path", body.get("path", getattr(action, "path", "")))),
                diff=str(extras.get("diff", body.get("diff", ""))),
            )
        exit_code = extras.get("exit_code", body.get("exit_code", 0))
        return CmdOutputObservation(
            content=content,
            command=str(extras.get("command", getattr(action, "command", ""))),
            exit_code=int(exit_code) if isinstance(exit_code, int) else 0,
            metadata=dict(extras),
        )

    def exec_command(
        self,
        command: str | Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
        timeout: float | None = None,
        stdin: str | bytes | None = None,
    ) -> ExecCommandResult:
        """Execute a command directly via Codewire SDK with user/path validation and output caps."""
        sandbox = self.sandbox
        if isinstance(command, str):
            if not command.strip():
                raise ValueError("command must be a non-empty string")
            argv: list[str] = ["/bin/sh", "-c", command]
        elif isinstance(command, Sequence) and not isinstance(command, (bytes, bytearray)):
            argv = list(command)
            if not argv or not all(isinstance(part, str) and part and "\x00" not in part for part in argv):
                raise ValueError("command sequence must contain non-empty strings without NUL bytes")
        else:
            raise TypeError("command must be a str or sequence of str")

        resolved_cwd = (
            resolve_sandbox_path(
                self._runtime_config.working_directory,
                cwd,
                restrict_to_workspace=self._runtime_config.restrict_paths_to_workspace,
            )
            if cwd is not None
            else self._runtime_config.working_directory
        )

        merged_env = dict(self._runtime_env)
        if env:
            merged_env.update(validate_env_vars(env))

        effective_user = user if user is not None else self._runtime_config.username
        if effective_user is not None:
            safe_user = validate_user(effective_user)
            effective_cmd: list[str] = ["su", "-s", "/bin/sh", safe_user, "-c", shlex.join(argv)]
        else:
            effective_cmd = argv

        try:
            result = sandbox.commands.run(
                effective_cmd,
                cwd=resolved_cwd,
                env=merged_env or None,
                timeout=timeout,
                stdin=stdin,
            )
        except Exception as exc:
            if is_timeout_error(exc):
                raise TimeoutError(str(exc)) from exc
            if is_permission_denied_error(exc):
                raise PermissionError(str(exc)) from exc
            raise

        stdout = str(getattr(result, "stdout", "") or "")
        stderr = str(getattr(result, "stderr", "") or "")
        max_bytes = self._runtime_config.limits.max_exec_output_bytes
        stdout_bytes = len(stdout.encode("utf-8", errors="replace"))
        stderr_bytes = len(stderr.encode("utf-8", errors="replace"))
        total_bytes = stdout_bytes + stderr_bytes
        truncated = False

        if total_bytes > max_bytes:
            combined = stdout if not stderr else f"{stdout}\n{stderr}"
            capped, _ = truncate_utf8(combined, max_bytes)
            if not self._runtime_config.limits.truncate_exec_output:
                raise OutputLimitExceededError(
                    f"Command output ({total_bytes} bytes) exceeded limit of {max_bytes} bytes",
                    truncated_output=capped,
                )
            truncated = True
            # Split budget proportionally while guaranteeing combined UTF-8 bytes <= max_bytes.
            if not stderr:
                stdout, _ = truncate_utf8(stdout, max_bytes)
            elif not stdout:
                stderr, _ = truncate_utf8(stderr, max_bytes)
            else:
                stdout_budget = max(1, min(stdout_bytes, max_bytes // 2))
                stderr_budget = max(1, max_bytes - stdout_budget)
                stdout, _ = truncate_utf8(stdout, stdout_budget)
                stderr, _ = truncate_utf8(stderr, stderr_budget)

        return ExecCommandResult(
            exit_code=int(getattr(result, "exit_code", 0)),
            stdout=stdout,
            stderr=stderr,
            truncated=truncated,
        )

    def run(self, action: Any) -> Any:
        """Execute an OpenHands ``CmdRunAction`` (or command string)."""
        if isinstance(action, str):
            action = CmdRunAction(command=action)

        if self._runtime_config.mode == "action_server":
            if OPENHANDS_INSTALLED and hasattr(ActionExecutionClient, "run"):
                return super().run(action)  # type: ignore[misc]
            return self._send_http_action(action)

        command = str(getattr(action, "command", ""))
        cwd = getattr(action, "cwd", None)
        timeout = getattr(action, "timeout", None)
        try:
            res = self.exec_command(command, cwd=cwd, timeout=timeout)
        except TimeoutError as exc:
            return ErrorObservation(content=f"Command timed out: {exc}")
        except PermissionError as exc:
            return ErrorObservation(content=f"Permission denied: {exc}")
        except OutputLimitExceededError as exc:
            return ErrorObservation(content=str(exc))

        combined = res.stdout if not res.stderr else (f"{res.stdout}\n{res.stderr}" if res.stdout else res.stderr)
        return CmdOutputObservation(
            content=combined,
            command=command,
            exit_code=res.exit_code,
            metadata={
                "exit_code": res.exit_code,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "truncated": res.truncated,
            },
        )

    def _read_remote_bytes_capped(self, resolved_path: str) -> bytes:
        sandbox = self.sandbox
        max_size = self._runtime_config.limits.max_read_file_bytes
        try:
            entry = sandbox.files.stat(resolved_path)
        except Exception as exc:
            if is_not_found_error(exc):
                raise FileNotFoundError(resolved_path) from exc
            if is_permission_denied_error(exc):
                raise PermissionError(str(exc)) from exc
            if is_timeout_error(exc):
                raise TimeoutError(str(exc)) from exc
            raise

        if entry.get("is_dir"):
            raise IsADirectoryError(resolved_path)
        reported_size = entry.get("size")
        if isinstance(reported_size, int) and reported_size > max_size:
            raise OutputLimitExceededError(
                f"File {resolved_path!r} size ({reported_size} bytes) exceeds limit of {max_size} bytes"
            )

        try:
            data = sandbox.files.read_bytes(resolved_path)
        except Exception as exc:
            if is_not_found_error(exc):
                raise FileNotFoundError(resolved_path) from exc
            if is_permission_denied_error(exc):
                raise PermissionError(str(exc)) from exc
            if is_timeout_error(exc):
                raise TimeoutError(str(exc)) from exc
            raise

        # Re-check actual payload size in case stat omitted size or file grew between stat and read.
        if len(data) > max_size:
            raise OutputLimitExceededError(
                f"File {resolved_path!r} read ({len(data)} bytes) exceeds limit of {max_size} bytes"
            )
        return data

    def _write_remote_bytes_capped(self, resolved_path: str, payload: bytes) -> None:
        sandbox = self.sandbox
        max_write = self._runtime_config.limits.max_write_file_bytes
        if len(payload) > max_write:
            raise OutputLimitExceededError(
                f"Write to {resolved_path!r} ({len(payload)} bytes) exceeds limit of {max_write} bytes"
            )
        try:
            entry = sandbox.files.stat(resolved_path)
        except Exception as exc:
            if not is_not_found_error(exc):
                if is_permission_denied_error(exc):
                    raise PermissionError(str(exc)) from exc
                raise
            entry = None

        if entry is not None and entry.get("is_dir"):
            raise IsADirectoryError(resolved_path)

        try:
            sandbox.files.write(resolved_path, payload)
        except Exception as exc:
            if is_permission_denied_error(exc):
                raise PermissionError(str(exc)) from exc
            if is_timeout_error(exc):
                raise TimeoutError(str(exc)) from exc
            raise

    def read(self, action: Any) -> Any:
        """Execute an OpenHands ``FileReadAction``."""
        if isinstance(action, str):
            action = FileReadAction(path=action)

        if self._runtime_config.mode == "action_server":
            if OPENHANDS_INSTALLED and hasattr(ActionExecutionClient, "read"):
                return super().read(action)  # type: ignore[misc]
            return self._send_http_action(action)

        raw_path = str(getattr(action, "path", ""))
        try:
            resolved_path = resolve_sandbox_path(
                self._runtime_config.working_directory,
                raw_path,
                restrict_to_workspace=self._runtime_config.restrict_paths_to_workspace,
            )
            data = self._read_remote_bytes_capped(resolved_path)
            text = data.decode("utf-8", errors="replace")
        except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, TimeoutError, OutputLimitExceededError) as exc:
            return ErrorObservation(content=str(exc))

        view_range = getattr(action, "view_range", None)
        start = getattr(action, "start", 0)
        end = getattr(action, "end", -1)
        lines = text.splitlines(keepends=True)
        if isinstance(view_range, Sequence) and len(view_range) == 2:
            lo = max(1, int(view_range[0])) - 1
            hi = len(lines) if int(view_range[1]) == -1 else int(view_range[1])
            text = "".join(lines[lo:hi])
        elif (isinstance(start, int) and start > 0) or (isinstance(end, int) and end >= 0):
            lo = max(0, int(start))
            hi = len(lines) if int(end) < 0 else int(end) + 1
            text = "".join(lines[lo:hi])

        return FileReadObservation(content=text, path=resolved_path)

    def write(self, action: Any) -> Any:
        """Execute an OpenHands ``FileWriteAction``."""
        if self._runtime_config.mode == "action_server":
            if OPENHANDS_INSTALLED and hasattr(ActionExecutionClient, "write"):
                return super().write(action)  # type: ignore[misc]
            return self._send_http_action(action)

        raw_path = str(getattr(action, "path", ""))
        content = getattr(action, "content", "")
        payload = content if isinstance(content, bytes) else str(content).encode("utf-8")
        try:
            resolved_path = resolve_sandbox_path(
                self._runtime_config.working_directory,
                raw_path,
                restrict_to_workspace=self._runtime_config.restrict_paths_to_workspace,
            )
            self._write_remote_bytes_capped(resolved_path, payload)
        except (ValueError, IsADirectoryError, PermissionError, TimeoutError, OutputLimitExceededError) as exc:
            return ErrorObservation(content=str(exc))

        return FileWriteObservation(content="", path=resolved_path)

    def edit(self, action: Any) -> Any:
        """Execute an OpenHands ``FileEditAction``."""
        if self._runtime_config.mode == "action_server":
            if OPENHANDS_INSTALLED and hasattr(ActionExecutionClient, "edit"):
                return super().edit(action)  # type: ignore[misc]
            return self._send_http_action(action)

        raw_path = str(getattr(action, "path", ""))
        command = str(getattr(action, "command", "str_replace") or "str_replace")
        if command == "view":
            return self.read(FileReadAction(path=raw_path, view_range=getattr(action, "view_range", None)))

        try:
            resolved_path = resolve_sandbox_path(
                self._runtime_config.working_directory,
                raw_path,
                restrict_to_workspace=self._runtime_config.restrict_paths_to_workspace,
            )
        except ValueError as exc:
            return ErrorObservation(content=str(exc))

        if command == "create":
            file_text = getattr(action, "file_text", None)
            if file_text is None:
                file_text = getattr(action, "content", "")
            try:
                if self.sandbox.files.exists(resolved_path):
                    return ErrorObservation(content=f"File already exists: {resolved_path}")
                new_text = str(file_text)
                self._write_remote_bytes_capped(resolved_path, new_text.encode("utf-8"))
            except (IsADirectoryError, PermissionError, TimeoutError, OutputLimitExceededError) as exc:
                return ErrorObservation(content=str(exc))
            return FileEditObservation(
                content=f"Created file {resolved_path}",
                path=resolved_path,
                prev_exist=False,
                old_content="",
                new_content=new_text,
            )

        try:
            old_text = self._read_remote_bytes_capped(resolved_path).decode("utf-8", errors="replace")
        except (FileNotFoundError, IsADirectoryError, PermissionError, TimeoutError, OutputLimitExceededError) as exc:
            return ErrorObservation(content=str(exc))

        if command == "str_replace":
            old_str = getattr(action, "old_str", None)
            new_str = getattr(action, "new_str", "")
            if not old_str:
                return ErrorObservation(content="FileEditAction str_replace requires non-empty old_str")
            occurrences = old_text.count(old_str)
            if occurrences == 0:
                return ErrorObservation(content=f"old_str not found in {resolved_path}")
            if occurrences > 1:
                return ErrorObservation(
                    content=f"old_str matched {occurrences} times in {resolved_path}; must be unique"
                )
            new_text = old_text.replace(old_str, "" if new_str is None else str(new_str), 1)
        elif command == "insert":
            insert_line = getattr(action, "insert_line", None)
            new_str = getattr(action, "new_str", "")
            lines = old_text.splitlines(keepends=True)
            if insert_line is None or isinstance(insert_line, bool) or not isinstance(insert_line, int):
                return ErrorObservation(content="FileEditAction insert requires integer insert_line")
            if insert_line < 0 or insert_line > len(lines):
                return ErrorObservation(
                    content=f"insert_line {insert_line} out of range [0, {len(lines)}] for {resolved_path}"
                )
            insertion = "" if new_str is None else str(new_str)
            if insertion and not insertion.endswith("\n"):
                insertion += "\n"
            updated_lines = lines[:insert_line] + [insertion] + lines[insert_line:]
            new_text = "".join(updated_lines)
        else:
            return ErrorObservation(content=f"Unsupported FileEditAction command: {command!r}")

        try:
            self._write_remote_bytes_capped(resolved_path, new_text.encode("utf-8"))
        except (IsADirectoryError, PermissionError, TimeoutError, OutputLimitExceededError) as exc:
            return ErrorObservation(content=str(exc))

        diff = "".join(
            difflib.unified_diff(
                old_text.splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile=resolved_path,
                tofile=resolved_path,
            )
        )
        return FileEditObservation(
            content=diff or f"Edited {resolved_path}",
            path=resolved_path,
            prev_exist=True,
            old_content=old_text,
            new_content=new_text,
            diff=diff,
        )

    def list_files(self, path: str | None = None) -> list[str]:
        """List directory entries inside the Codewire sandbox."""
        resolved = (
            resolve_sandbox_path(
                self._runtime_config.working_directory,
                path,
                restrict_to_workspace=self._runtime_config.restrict_paths_to_workspace,
            )
            if path is not None
            else self._runtime_config.working_directory
        )
        entries = self.sandbox.files.list(resolved)
        names: list[str] = []
        for entry in entries:
            name = validate_entry_name(str(entry.get("name", "")))
            names.append(f"{name}/" if entry.get("is_dir") else name)
        return sorted(names)

    def copy_to(
        self,
        host_src: str | Path,
        sandbox_dest: str,
        recursive: bool = False,
    ) -> None:
        """Upload a local file or directory into the Codewire sandbox.

        Symlinks escaping ``host_src`` are refused, special non-regular files
        are rejected, and small files are batched via ``sandbox.files.write_many``.
        """
        sandbox = self.sandbox
        src = Path(host_src)
        dest_dir = resolve_sandbox_path(
            self._runtime_config.working_directory,
            sandbox_dest,
            restrict_to_workspace=self._runtime_config.restrict_paths_to_workspace,
        )
        max_write = self._runtime_config.limits.max_write_file_bytes

        if not src.exists():
            raise FileNotFoundError(f"Local path does not exist: {src}")

        if src.is_dir():
            if not recursive:
                raise IsADirectoryError(f"Set recursive=True to copy directory: {src}")

            resolved_root = src.resolve()
            sandbox.files.make_dir(dest_dir)
            batch: list[tuple[str, bytes]] = []
            batch_bytes = 0

            def flush_batch() -> None:
                nonlocal batch, batch_bytes
                if batch:
                    sandbox.files.write_many(batch)
                    batch = []
                    batch_bytes = 0

            for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
                current_dir = Path(dirpath)
                rel_dir = current_dir.relative_to(src)

                safe_dirnames: list[str] = []
                for dirname in sorted(dirnames):
                    candidate = current_dir / dirname
                    if candidate.is_symlink():
                        ensure_local_subpath_safe(resolved_root, candidate)
                        continue
                    safe_dirnames.append(dirname)
                dirnames[:] = safe_dirnames

                if not filenames and not dirnames and rel_dir != Path("."):
                    sandbox.files.make_dir(join_remote_path(dest_dir, rel_dir.as_posix()))

                for filename in sorted(filenames):
                    local_file = current_dir / filename
                    if local_file.is_symlink():
                        ensure_local_subpath_safe(resolved_root, local_file)
                    if not local_file.is_file():
                        raise ValueError(f"Refusing non-regular file during copy_to: {local_file}")

                    file_size = local_file.stat().st_size
                    if file_size > max_write:
                        raise OutputLimitExceededError(
                            f"Local file {local_file} ({file_size} bytes) exceeds write limit of {max_write} bytes"
                        )

                    data = local_file.read_bytes()
                    if len(data) > max_write:
                        raise OutputLimitExceededError(
                            f"Local file {local_file} ({len(data)} bytes) exceeds write limit of {max_write} bytes"
                        )

                    rel_file = (rel_dir / filename).as_posix()
                    remote_file = join_remote_path(dest_dir, rel_file)

                    if len(data) > _WRITE_MANY_MAX_BYTES:
                        flush_batch()
                        sandbox.files.write(remote_file, data)
                        continue

                    if len(batch) >= _WRITE_MANY_MAX_FILES or (
                        batch and batch_bytes + len(data) > _WRITE_MANY_MAX_BYTES
                    ):
                        flush_batch()

                    batch.append((remote_file, data))
                    batch_bytes += len(data)

            flush_batch()
            return

        if not src.is_file():
            raise ValueError(f"Refusing non-regular file during copy_to: {src}")
        file_size = src.stat().st_size
        if file_size > max_write:
            raise OutputLimitExceededError(
                f"Local file {src} ({file_size} bytes) exceeds write limit of {max_write} bytes"
            )
        data = src.read_bytes()
        if len(data) > max_write:
            raise OutputLimitExceededError(
                f"Local file {src} ({len(data)} bytes) exceeds write limit of {max_write} bytes"
            )
        # OpenHands copy_to(file, dest_dir) places the file inside dest_dir.
        remote_target = join_remote_path(dest_dir, validate_entry_name(src.name))
        sandbox.files.write(remote_target, data)

    def _stat_remote_no_symlink_escape(self, resolved_remote: str) -> dict[str, Any]:
        """Stat ``resolved_remote`` and reject symlinks at the target (and workspace ancestors)."""
        sandbox = self.sandbox
        if self._runtime_config.restrict_paths_to_workspace:
            base = self._runtime_config.working_directory.rstrip("/") or "/"
            if resolved_remote != base and (base == "/" or resolved_remote.startswith(base + "/")):
                rel = resolved_remote[len(base) :].lstrip("/")
                parts = [p for p in rel.split("/") if p]
                cursor = base
                for part in parts[:-1]:
                    cursor = join_remote_path(cursor, part)
                    try:
                        ancestor_stat = sandbox.files.stat(cursor)
                    except Exception as exc:
                        if is_not_found_error(exc):
                            raise FileNotFoundError(resolved_remote) from exc
                        if is_permission_denied_error(exc):
                            raise PermissionError(str(exc)) from exc
                        if is_timeout_error(exc):
                            raise TimeoutError(str(exc)) from exc
                        raise
                    if ancestor_stat.get("is_symlink"):
                        raise ValueError(f"Refusing to traverse remote symlink: {cursor}")

        try:
            root_stat = sandbox.files.stat(resolved_remote)
        except Exception as exc:
            if is_not_found_error(exc):
                raise FileNotFoundError(resolved_remote) from exc
            if is_permission_denied_error(exc):
                raise PermissionError(str(exc)) from exc
            if is_timeout_error(exc):
                raise TimeoutError(str(exc)) from exc
            raise

        if root_stat.get("is_symlink"):
            raise ValueError(f"Refusing to copy remote symlink: {resolved_remote}")
        return root_stat

    def copy_from(self, path: str) -> Path:
        """Download a remote file or directory into a temporary zip archive.

        Matches OpenHands ``Runtime.copy_from(path) -> Path``. Remote symlinks
        (including the root target and directory entries) are rejected/skipped,
        traversal entry names are rejected, and per-file, total bytes, file
        count, and directory depth caps are enforced.
        """
        sandbox = self.sandbox
        limits = self._runtime_config.limits
        resolved_remote = resolve_sandbox_path(
            self._runtime_config.working_directory,
            path,
            restrict_to_workspace=self._runtime_config.restrict_paths_to_workspace,
        )
        root_stat = self._stat_remote_no_symlink_escape(resolved_remote)

        fd, tmp_name = tempfile.mkstemp(prefix="codewire-openhands-", suffix=".zip")
        os.close(fd)
        zip_path = Path(tmp_name)

        try:
            total_bytes = 0
            file_count = 0
            with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
                if not root_stat.get("is_dir"):
                    data = self._read_remote_bytes_capped(resolved_remote)
                    if len(data) > limits.max_download_total_bytes:
                        raise OutputLimitExceededError(
                            f"Download exceeded total limit of {limits.max_download_total_bytes} bytes"
                        )
                    arcname = validate_entry_name(posixpath.basename(resolved_remote) or "file")
                    archive.writestr(arcname, data)
                    return zip_path

                stack: list[tuple[str, str, int]] = [(resolved_remote, "", 0)]
                while stack:
                    current_remote, rel_prefix, depth = stack.pop()
                    if depth > limits.max_dir_depth:
                        raise OutputLimitExceededError(
                            f"Remote directory depth exceeded limit of {limits.max_dir_depth}"
                        )
                    entries = sandbox.files.list(current_remote)
                    for entry in entries:
                        if entry.get("is_symlink"):
                            continue
                        entry_name = validate_entry_name(str(entry.get("name", "")))
                        child_remote = join_remote_path(current_remote, entry_name)
                        child_rel = f"{rel_prefix}/{entry_name}" if rel_prefix else entry_name
                        if entry.get("is_dir"):
                            stack.append((child_remote, child_rel, depth + 1))
                        else:
                            file_count += 1
                            if file_count > limits.max_download_files:
                                raise OutputLimitExceededError(
                                    f"Download file count exceeded limit of {limits.max_download_files}"
                                )
                            data = self._read_remote_bytes_capped(child_remote)
                            total_bytes += len(data)
                            if total_bytes > limits.max_download_total_bytes:
                                raise OutputLimitExceededError(
                                    f"Download exceeded total limit of {limits.max_download_total_bytes} bytes"
                                )
                            archive.writestr(child_rel, data)
            return zip_path
        except BaseException:
            zip_path.unlink(missing_ok=True)
            raise

    def download_file(self, remote_path: str, local_path: str | Path) -> Path:
        """Download a single file from the Codewire sandbox with size enforcement."""
        resolved = resolve_sandbox_path(
            self._runtime_config.working_directory,
            remote_path,
            restrict_to_workspace=self._runtime_config.restrict_paths_to_workspace,
        )
        data = self._read_remote_bytes_capped(resolved)
        dst = Path(local_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        return dst

    def download_dir(self, remote_dir: str, local_dir: str | Path) -> Path:
        """Recursively download a remote directory into ``local_dir`` safely."""
        sandbox = self.sandbox
        limits = self._runtime_config.limits
        resolved_remote = resolve_sandbox_path(
            self._runtime_config.working_directory,
            remote_dir,
            restrict_to_workspace=self._runtime_config.restrict_paths_to_workspace,
        )
        root_stat = self._stat_remote_no_symlink_escape(resolved_remote)
        if not root_stat.get("is_dir"):
            raise NotADirectoryError(f"Remote path is not a directory: {resolved_remote}")

        local_root = Path(local_dir)
        local_root.mkdir(parents=True, exist_ok=True)
        resolved_local_root = local_root.resolve()

        total_bytes = 0
        file_count = 0
        stack: list[tuple[str, Path, int]] = [(resolved_remote, local_root, 0)]
        while stack:
            current_remote, current_local, depth = stack.pop()
            if depth > limits.max_dir_depth:
                raise OutputLimitExceededError(
                    f"Remote directory depth exceeded limit of {limits.max_dir_depth}"
                )
            for entry in sandbox.files.list(current_remote):
                if entry.get("is_symlink"):
                    continue
                entry_name = validate_entry_name(str(entry.get("name", "")))
                child_remote = join_remote_path(current_remote, entry_name)
                child_local = current_local / entry_name
                ensure_local_subpath_safe(resolved_local_root, child_local)
                if entry.get("is_dir"):
                    child_local.mkdir(parents=True, exist_ok=True)
                    stack.append((child_remote, child_local, depth + 1))
                else:
                    file_count += 1
                    if file_count > limits.max_download_files:
                        raise OutputLimitExceededError(
                            f"Download file count exceeded limit of {limits.max_download_files}"
                        )
                    data = self._read_remote_bytes_capped(child_remote)
                    total_bytes += len(data)
                    if total_bytes > limits.max_download_total_bytes:
                        raise OutputLimitExceededError(
                            f"Download exceeded total limit of {limits.max_download_total_bytes} bytes"
                        )
                    child_local.parent.mkdir(parents=True, exist_ok=True)
                    child_local.write_bytes(data)

        return local_root
