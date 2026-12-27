"""Harbor ``BaseEnvironment`` provider backed by Codewire cloud sandboxes."""

from __future__ import annotations

import asyncio
import io
import logging
import os
import posixpath
import shlex
import tarfile
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from uuid import uuid4

from codewire_harbor._compat import (
    BaseEnvironment,
    EnvironmentCapabilities,
    ExecResult,
    is_idempotent_delete_error,
    is_timeout_error,
    load_codewire_sandbox_cls,
)
from codewire_harbor.config import CodewireEnvironmentConfig

_WORKSPACE_ROOT = "/workspace"
_TRANSFER_TIMEOUT_SEC = 600


def _wrap_command_for_user(command: str | Sequence[str], user: str | int | None) -> str | Sequence[str]:
    """Wrap *command* to run as *user* via su when a non-root user is requested."""
    if user is None or str(user) in ("root", "0"):
        return command
    cmd_str = command if isinstance(command, str) else shlex.join(command)
    if isinstance(user, int) or str(user).isdigit():
        uid = int(user)
        user_arg = f'"$(getent passwd {uid} | cut -d: -f1)"'
    else:
        user_arg = shlex.quote(str(user))
    wrapped = (
        "if [ -x /bin/bash ]; then shell=/bin/bash; else shell=/bin/sh; fi; "
        f'exec su {user_arg} -s "$shell" -c {shlex.quote(cmd_str)}'
    )
    return ["/bin/sh", "-c", wrapped]


def _tar_pack_succeeded(
    return_code: int | None,
    *,
    stdout: str | None = None,
    stderr: str | None = None,
    logger: logging.Logger | None = None,
) -> bool:
    """Accept exit 0 or GNU tar exit 1 when only changed-file warnings occurred."""
    if return_code == 0:
        return True
    lines = [
        line.strip()
        for output in (stdout, stderr)
        for line in (output or "").splitlines()
        if line.strip()
    ]
    accepted = (
        return_code == 1
        and bool(lines)
        and all(line.endswith("file changed as we read it") for line in lines)
    )
    if accepted and logger is not None:
        logger.warning(
            "tar reported files changed while packing; the archive may be "
            "incomplete: %s",
            "; ".join(lines),
        )
    return accepted


def _validate_no_escaping_symlinks(root: Path) -> None:
    """Refuse symlinks inside ``root`` that resolve outside ``root``."""
    resolved_root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current_dir = Path(dirpath)
        for name in (*dirnames, *filenames):
            candidate = current_dir / name
            if candidate.is_symlink():
                resolved_target = candidate.resolve()
                try:
                    resolved_target.relative_to(resolved_root)
                except ValueError as exc:
                    raise ValueError(
                        f"Refusing symlink escaping source_dir: {candidate}"
                    ) from exc


def _pack_dir_to_gzip_tar(source_dir: Path) -> bytes:
    """Pack *source_dir* children into a gzipped tar archive preserving modes and symlinks."""
    _validate_no_escaping_symlinks(source_dir)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for child in sorted(source_dir.iterdir()):
            tar.add(child, arcname=child.name)
    return buf.getvalue()


def _extract_tar_bytes(data: bytes, target_dir: Path, logger: logging.Logger | None = None) -> None:
    """Extract a tar archive into *target_dir* using the safe ``data`` filter."""
    target_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        for member in tar:
            if member.isdev():
                continue
            try:
                tar.extract(member, target_dir, filter="data")
            except tarfile.FilterError as exc:
                if logger is not None:
                    logger.debug("Skipping refused tar member %r: %s", member.name, exc)


class CodewireEnvironment(BaseEnvironment):
    """Run Harbor evaluation and RL rollout trials in isolated Codewire VMs.

    All blocking calls into ``codewire`` (ConnectRPC) run via ``asyncio.to_thread``
    so Harbor can schedule high-concurrency trial bursts without stalling its
    event loop.

    Codewire's ``FileService`` confines direct file RPCs (``sandbox.files.*``)
    to ``/workspace``. Transfers outside ``/workspace`` and directory transfers
    stage gzipped tar archives or temporary files through ``/workspace`` and
    unpack/pack/move them via ``exec`` so permissions, symlinks, empty
    directories, and paths such as ``/tests``, ``/logs/verifier``, and ``/tmp``
    are handled faithfully.
    """

    def __init__(
        self,
        environment_dir: Path,
        environment_name: str,
        session_id: str,
        trial_paths: Any,
        task_env_config: Any,
        logger: logging.Logger | None = None,
        *,
        image: str | None = None,
        preset: str | None = None,
        preset_id: str | None = None,
        snapshot: str | None = None,
        name: str | None = None,
        working_directory: str | None = None,
        env: Mapping[str, str] | None = None,
        resources: Mapping[str, Any] | None = None,
        labels: Mapping[str, str] | None = None,
        network_policy: str | None = None,
        no_internet_network_policy: str | None = None,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        profile: str | None = None,
        network: str | None = None,
        timeout: int | None = None,
        wait_timeout: float | None = None,
        api_key: str | None = None,
        organization_id: str | None = None,
        api_url: str | None = None,
        client: Any | None = None,
        sandbox_cls: Any | None = None,
        **kwargs: Any,
    ) -> None:
        # Resolve config before super().__init__(), which invokes _validate_definition().
        self._config = CodewireEnvironmentConfig.resolve(
            environment_name=environment_name,
            session_id=session_id,
            task_env_config=task_env_config,
            image=image,
            preset=preset,
            preset_id=preset_id,
            snapshot=snapshot,
            name=name,
            working_directory=working_directory,
            env=env,
            resources=resources,
            labels=labels,
            network_policy=network_policy,
            no_internet_network_policy=no_internet_network_policy,
            isolation_tier=isolation_tier,
            visibility=visibility,
            profile=profile,
            network=network,
            timeout=timeout,
            wait_timeout=wait_timeout,
            api_key=api_key,
            organization_id=organization_id,
            api_url=api_url,
        )
        self._client = client
        self._sandbox_cls = sandbox_cls
        self._sandbox: Any | None = None
        super().__init__(
            environment_dir=environment_dir,
            environment_name=environment_name,
            session_id=session_id,
            trial_paths=trial_paths,
            task_env_config=task_env_config,
            logger=logger,
            **kwargs,
        )

    @staticmethod
    def type() -> str:
        return "codewire"

    @property
    def is_mounted(self) -> bool:
        return False

    @property
    def supports_mounts(self) -> bool:
        return False

    @property
    def capabilities(self) -> EnvironmentCapabilities:
        return EnvironmentCapabilities(
            gpus=False,
            tpus=False,
            disable_internet=True,
        )

    @property
    def config(self) -> CodewireEnvironmentConfig:
        """Resolved Codewire provisioning settings for this trial."""
        return self._config

    @property
    def sandbox(self) -> Any:
        """Active ``codewire.Sandbox`` instance."""
        if self._sandbox is None:
            raise RuntimeError("Codewire sandbox is not running; call start() first")
        return self._sandbox

    @property
    def sandbox_id(self) -> str | None:
        """ID of the active Codewire sandbox, or ``None`` when stopped."""
        return getattr(self._sandbox, "id", None) if self._sandbox is not None else None

    def _validate_definition(self) -> None:
        if any(
            (
                self._config.image,
                self._config.preset,
                self._config.preset_id,
                self._config.snapshot,
            )
        ):
            return

        dockerfile = Path(self.environment_dir) / "Dockerfile"
        if dockerfile.is_file():
            raise ValueError(
                "CodewireEnvironment requires a prebuilt container image "
                "(task_env_config.docker_image or image=...), preset/preset_id, or "
                f"snapshot; local Dockerfile builds ({dockerfile}) must be pushed to a "
                "registry or captured as a Codewire snapshot first."
            )

        raise ValueError(
            "CodewireEnvironment requires one of: task_env_config.docker_image, "
            "image, preset, preset_id, or snapshot (or CODEWIRE_HARBOR_IMAGE / "
            "CODEWIRE_HARBOR_PRESET / CODEWIRE_HARBOR_SNAPSHOT)."
        )

    async def start(self, force_build: bool = False) -> None:
        """Provision a Codewire sandbox and wait until it is running."""
        if self._sandbox is not None:
            return
        if force_build and self.logger:
            self.logger.debug(
                "CodewireEnvironment ignores force_build=True; sandboxes start from "
                "configured images, presets, or snapshots."
            )

        sandbox_cls = self._sandbox_cls or load_codewire_sandbox_cls()
        create_kwargs = self._config.to_sandbox_create_kwargs()
        if self._client is not None:
            create_kwargs["client"] = self._client

        cancelled = threading.Event()
        cleanup_lock = threading.Lock()
        created: list[Any] = []

        def _cleanup_cancelled(sb: Any) -> None:
            try:
                sb.delete()
            except Exception as cleanup_exc:
                if not is_idempotent_delete_error(cleanup_exc) and self.logger:
                    self.logger.warning(
                        "Failed to delete sandbox %r created after start() cancellation: %s",
                        getattr(sb, "id", None),
                        cleanup_exc,
                    )
            finally:
                close = getattr(sb, "close", None)
                if callable(close):
                    close()

        def _create() -> Any:
            sb = sandbox_cls.create(**create_kwargs)
            with cleanup_lock:
                if not cancelled.is_set():
                    created.append(sb)
                    return sb
            _cleanup_cancelled(sb)
            return None

        try:
            sandbox = await asyncio.to_thread(_create)
        except BaseException:
            leaked: Any | None = None
            with cleanup_lock:
                cancelled.set()
                if created:
                    leaked = created.pop()
            if leaked is not None:
                await asyncio.to_thread(_cleanup_cancelled, leaked)
            raise
        if sandbox is None:
            raise asyncio.CancelledError()
        self._sandbox = sandbox

    async def stop(self, delete: bool = True) -> None:
        """Stop or delete the Codewire sandbox and release SDK transport handles."""
        sandbox = self._sandbox
        if sandbox is None:
            return
        self._sandbox = None

        def _teardown() -> None:
            try:
                if delete:
                    try:
                        sandbox.delete()
                    except Exception as exc:
                        if not is_idempotent_delete_error(exc):
                            raise
                else:
                    sandbox.stop()
            finally:
                close = getattr(sandbox, "close", None)
                if callable(close):
                    close()

        await asyncio.to_thread(_teardown)

    async def exec(
        self,
        command: str | Sequence[str],
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_sec: int | float | None = None,
        user: str | int | None = None,
        **kwargs: Any,
    ) -> ExecResult:
        """Execute a command inside the Codewire sandbox."""
        sandbox = self.sandbox
        effective_timeout = timeout_sec if timeout_sec is not None else kwargs.get("timeout")
        effective_command = _wrap_command_for_user(command, user)

        def _run() -> Any:
            try:
                return sandbox.commands.run(
                    effective_command,
                    cwd=cwd,
                    env=dict(env) if env is not None else None,
                    timeout=effective_timeout,
                    user="root",
                )
            except Exception as exc:
                if is_timeout_error(exc):
                    raise TimeoutError(str(exc)) from exc
                raise

        result = await asyncio.to_thread(_run)
        return ExecResult(
            stdout=result.stdout,
            stderr=result.stderr,
            return_code=result.exit_code,
        )

    def _resolve_remote_path(self, remote_path: Path | str) -> str:
        raw = str(remote_path)
        if posixpath.isabs(raw):
            return posixpath.normpath(raw)
        return posixpath.normpath(posixpath.join(self._config.working_directory, raw))

    def _is_under_workspace(self, remote_path: str) -> bool:
        norm = self._resolve_remote_path(remote_path)
        return norm.startswith(f"{_WORKSPACE_ROOT}/")

    @staticmethod
    def _staging_path(suffix: str) -> str:
        return f"{_WORKSPACE_ROOT}/.harbor-transfer-{uuid4().hex}{suffix}"

    def _remove_staged(self, sandbox: Any, staged_path: str) -> None:
        try:
            remove = getattr(sandbox.files, "remove", None)
            if callable(remove):
                remove(staged_path, recursive=False, force=True)
                return
        except Exception as exc:
            if self.logger:
                self.logger.debug("Failed to remove staged file %r via files API: %s", staged_path, exc)
        try:
            sandbox.commands.run(f"rm -f -- {shlex.quote(staged_path)}", timeout=30, user="root")
        except Exception as exc:
            if self.logger:
                self.logger.debug("Failed to remove staged file %r via rm: %s", staged_path, exc)

    async def upload_file(self, source_path: Path | str, target_path: Path | str) -> None:
        """Upload a single local file into the Codewire sandbox."""
        sandbox = self.sandbox
        local_path = Path(source_path)
        resolved_target = self._resolve_remote_path(target_path)

        def _upload() -> None:
            if not local_path.exists():
                raise FileNotFoundError(f"Local file does not exist: {local_path}")
            if local_path.is_dir():
                raise IsADirectoryError(f"Expected a file, got directory: {local_path}")
            data = local_path.read_bytes()
            if self._is_under_workspace(resolved_target):
                sandbox.files.write(resolved_target, data)
                return

            staged = self._staging_path(".bin")
            sandbox.files.write(staged, data)
            moved = False
            try:
                parent = posixpath.dirname(resolved_target) or "/"
                cmd = (
                    f"mkdir -p {shlex.quote(parent)} && "
                    f"mv -f -- {shlex.quote(staged)} {shlex.quote(resolved_target)}"
                )
                res = sandbox.commands.run(cmd, timeout=_TRANSFER_TIMEOUT_SEC, user="root")
                if res.exit_code != 0:
                    output = res.stderr or res.stdout or "no output"
                    raise RuntimeError(
                        f"Failed to move uploaded file to {resolved_target!r} "
                        f"(exit {res.exit_code}): {output}"
                    )
                moved = True
            finally:
                if not moved:
                    self._remove_staged(sandbox, staged)

        await asyncio.to_thread(_upload)

    async def download_file(self, source_path: Path | str, target_path: Path | str) -> None:
        """Download a single file from the Codewire sandbox to the local filesystem."""
        sandbox = self.sandbox
        resolved_source = self._resolve_remote_path(source_path)
        local_path = Path(target_path)

        def _download() -> None:
            if self._is_under_workspace(resolved_source):
                data = sandbox.files.read_bytes(resolved_source)
            else:
                staged = self._staging_path(".bin")
                try:
                    res = sandbox.commands.run(
                        f"cp -f -- {shlex.quote(resolved_source)} {shlex.quote(staged)} && "
                        f"chmod 0644 -- {shlex.quote(staged)}",
                        timeout=_TRANSFER_TIMEOUT_SEC,
                        user="root",
                    )
                    if res.exit_code != 0:
                        output = res.stderr or res.stdout or "no output"
                        raise RuntimeError(
                            f"Failed to stage remote file {resolved_source!r} "
                            f"(exit {res.exit_code}): {output}"
                        )
                    data = sandbox.files.read_bytes(staged)
                finally:
                    self._remove_staged(sandbox, staged)

            local_path.parent.mkdir(parents=True, exist_ok=True)
            local_path.write_bytes(data)

        await asyncio.to_thread(_download)

    async def upload_dir(self, source_dir: Path | str, target_dir: Path | str) -> None:
        """Upload a local directory via a gzipped tar archive staged in ``/workspace``.

        Preserves executable permissions, in-tree symlinks, and empty directories,
        and works for target paths outside ``/workspace`` (such as ``/tests``).
        Symlinks escaping ``source_dir`` are refused.
        """
        sandbox = self.sandbox
        root = Path(source_dir)
        resolved_target = self._resolve_remote_path(target_dir)

        def _upload_tree() -> None:
            if not root.exists():
                raise FileNotFoundError(f"Local directory does not exist: {root}")
            if not root.is_dir():
                raise NotADirectoryError(f"Expected a directory, got: {root}")

            archive_bytes = _pack_dir_to_gzip_tar(root)
            staged = self._staging_path(".tar.gz")
            sandbox.files.write(staged, archive_bytes)
            try:
                cmd = (
                    f"mkdir -p {shlex.quote(resolved_target)} && "
                    f"tar -xzf {shlex.quote(staged)} --no-same-owner "
                    f"-C {shlex.quote(resolved_target)}"
                )
                res = sandbox.commands.run(cmd, timeout=_TRANSFER_TIMEOUT_SEC, user="root")
                if res.exit_code != 0:
                    output = res.stderr or res.stdout or "no output"
                    raise RuntimeError(
                        f"Failed to unpack uploaded directory into {resolved_target!r} "
                        f"(exit {res.exit_code}): {output}"
                    )
            finally:
                self._remove_staged(sandbox, staged)

        await asyncio.to_thread(_upload_tree)

    async def download_dir(self, source_dir: Path | str, target_dir: Path | str) -> None:
        """Download a remote directory via a gzipped tar archive staged in ``/workspace``.

        Works for paths outside ``/workspace`` (such as ``/logs/verifier`` and
        ``/logs/agent``). Uses tarfile's ``data`` extraction filter so path
        traversal entries and escaping symlinks cannot write outside ``target_dir``.
        """
        sandbox = self.sandbox
        resolved_source = self._resolve_remote_path(source_dir)
        local_root = Path(target_dir)

        def _download_tree() -> None:
            staged = self._staging_path(".tar.gz")
            try:
                cmd = (
                    f"tar -czf {shlex.quote(staged)} -C {shlex.quote(resolved_source)} . && "
                    f"chmod 0644 -- {shlex.quote(staged)}"
                )
                res = sandbox.commands.run(cmd, timeout=_TRANSFER_TIMEOUT_SEC, user="root")
                if not _tar_pack_succeeded(
                    res.exit_code,
                    stdout=res.stdout,
                    stderr=res.stderr,
                    logger=self.logger,
                ):
                    output = res.stderr or res.stdout or "no output"
                    raise RuntimeError(
                        f"Failed to pack remote directory {resolved_source!r} "
                        f"(exit {res.exit_code}): {output}"
                    )
                archive_bytes = sandbox.files.read_bytes(staged)
                _extract_tar_bytes(archive_bytes, local_root, logger=self.logger)
            finally:
                self._remove_staged(sandbox, staged)

        await asyncio.to_thread(_download_tree)

    async def snapshot(self, name: str | None = None) -> Any:
        """Capture a Codewire snapshot of the active sandbox for branching rollouts."""
        sandbox = self.sandbox
        return await asyncio.to_thread(sandbox.snapshot, name)
