"""Harbor ``BaseEnvironment`` provider backed by Codewire cloud sandboxes."""

from __future__ import annotations

import asyncio
import logging
import os
import posixpath
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from codewire_harbor._compat import (
    BaseEnvironment,
    EnvironmentCapabilities,
    ExecResult,
    is_not_found_error,
    is_timeout_error,
    load_codewire_sandbox_cls,
)
from codewire_harbor.config import CodewireEnvironmentConfig

# Stay comfortably under Codewire FileService.WriteFiles limits (1,000 files / 16 MiB).
_WRITE_MANY_MAX_FILES = 500
_WRITE_MANY_MAX_BYTES = 12 * 1024 * 1024


def _join_remote_path(base: str, rel_posix: str) -> str:
    clean_base = base.rstrip("/") or "/"
    clean_rel = rel_posix.lstrip("/")
    if not clean_rel or clean_rel == ".":
        return clean_base
    return posixpath.join(clean_base, clean_rel)


def _validate_safe_entry_name(name: str) -> str:
    """Reject path traversal or separator characters in remote directory entry names."""
    if not name or name in {".", ".."} or "/" in name or "\\" in name or "\x00" in name:
        raise ValueError(f"Unsafe remote entry name refused during download: {name!r}")
    return name


class CodewireEnvironment(BaseEnvironment):
    """Run Harbor evaluation and RL rollout trials in isolated Codewire VMs.

    All blocking calls into ``codewire`` (ConnectRPC) run via ``asyncio.to_thread``
    so Harbor can schedule high-concurrency trial bursts without stalling its
    event loop.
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

        self._sandbox = await asyncio.to_thread(sandbox_cls.create, **create_kwargs)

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
                        if not is_not_found_error(exc):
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
        **kwargs: Any,
    ) -> ExecResult:
        """Execute a command inside the Codewire sandbox."""
        sandbox = self.sandbox
        effective_timeout = timeout_sec if timeout_sec is not None else kwargs.get("timeout")

        def _run() -> Any:
            try:
                return sandbox.commands.run(
                    command,
                    cwd=cwd,
                    env=dict(env) if env is not None else None,
                    timeout=effective_timeout,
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

    async def upload_file(self, source_path: Path | str, target_path: Path | str) -> None:
        """Upload a single local file into the Codewire sandbox."""
        sandbox = self.sandbox
        local_path = Path(source_path)
        remote_path = str(target_path)

        def _upload() -> None:
            if not local_path.exists():
                raise FileNotFoundError(f"Local file does not exist: {local_path}")
            if local_path.is_dir():
                raise IsADirectoryError(f"Expected a file, got directory: {local_path}")
            data = local_path.read_bytes()
            sandbox.files.write(remote_path, data)

        await asyncio.to_thread(_upload)

    async def download_file(self, source_path: Path | str, target_path: Path | str) -> None:
        """Download a single file from the Codewire sandbox to the local filesystem."""
        sandbox = self.sandbox
        remote_path = str(source_path)
        local_path = Path(target_path)

        def _download() -> None:
            data = sandbox.files.read_bytes(remote_path)
            local_path.parent.mkdir(parents=True, exist_ok=True)
            local_path.write_bytes(data)

        await asyncio.to_thread(_download)

    async def upload_dir(self, source_dir: Path | str, target_dir: Path | str) -> None:
        """Recursively upload a local directory into the Codewire sandbox.

        Small files are grouped into atomic ``WriteFiles`` batches while larger
        files stream individually through ``files.write``. Symlinks escaping
        ``source_dir`` are refused.
        """
        sandbox = self.sandbox
        root = Path(source_dir)
        remote_root = str(target_dir)

        def _upload_tree() -> None:
            if not root.exists():
                raise FileNotFoundError(f"Local directory does not exist: {root}")
            if not root.is_dir():
                raise NotADirectoryError(f"Expected a directory, got: {root}")

            resolved_root = root.resolve()
            sandbox.files.make_dir(remote_root)

            batch: list[tuple[str, bytes]] = []
            batch_bytes = 0

            def flush_batch() -> None:
                nonlocal batch, batch_bytes
                if batch:
                    sandbox.files.write_many(batch)
                    batch = []
                    batch_bytes = 0

            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                current_dir = Path(dirpath)
                rel_dir = current_dir.relative_to(root)

                # Guard against symlinked directories pointing outside source_dir.
                safe_dirnames: list[str] = []
                for dirname in sorted(dirnames):
                    candidate = current_dir / dirname
                    if candidate.is_symlink():
                        resolved_target = candidate.resolve()
                        try:
                            resolved_target.relative_to(resolved_root)
                        except ValueError as exc:
                            raise ValueError(
                                f"Refusing symlink escaping source_dir: {candidate}"
                            ) from exc
                        continue
                    safe_dirnames.append(dirname)
                dirnames[:] = safe_dirnames

                if not filenames and not dirnames and rel_dir != Path("."):
                    sandbox.files.make_dir(_join_remote_path(remote_root, rel_dir.as_posix()))

                for filename in sorted(filenames):
                    local_file = current_dir / filename
                    if local_file.is_symlink():
                        resolved_target = local_file.resolve()
                        try:
                            resolved_target.relative_to(resolved_root)
                        except ValueError as exc:
                            raise ValueError(
                                f"Refusing symlink escaping source_dir: {local_file}"
                            ) from exc

                    rel_file = (rel_dir / filename).as_posix()
                    remote_file = _join_remote_path(remote_root, rel_file)
                    data = local_file.read_bytes()
                    size = len(data)

                    if size > _WRITE_MANY_MAX_BYTES:
                        flush_batch()
                        sandbox.files.write(remote_file, data)
                        continue

                    if len(batch) >= _WRITE_MANY_MAX_FILES or (batch and batch_bytes + size > _WRITE_MANY_MAX_BYTES):
                        flush_batch()

                    batch.append((remote_file, data))
                    batch_bytes += size

            flush_batch()

        await asyncio.to_thread(_upload_tree)

    async def download_dir(self, source_dir: Path | str, target_dir: Path | str) -> None:
        """Recursively download a remote directory from the Codewire sandbox.

        Remote symlinks are skipped and path traversal entries are refused so an
        untrusted sandbox cannot write outside ``target_dir``.
        """
        sandbox = self.sandbox
        remote_root = str(source_dir)
        local_root = Path(target_dir)

        def _download_tree() -> None:
            local_root.mkdir(parents=True, exist_ok=True)
            resolved_local_root = local_root.resolve()
            stack: list[tuple[str, Path]] = [(remote_root, local_root)]

            while stack:
                current_remote, current_local = stack.pop()
                entries = sandbox.files.list(current_remote)
                for entry in entries:
                    if entry.get("is_symlink"):
                        continue
                    entry_name = _validate_safe_entry_name(str(entry.get("name", "")))
                    child_remote = _join_remote_path(current_remote, entry_name)
                    child_local = current_local / entry_name
                    resolved_child = child_local.resolve()
                    try:
                        resolved_child.relative_to(resolved_local_root)
                    except ValueError as exc:
                        raise ValueError(
                            f"Refusing path escaping target_dir during download: {entry_name!r}"
                        ) from exc

                    if entry.get("is_dir"):
                        child_local.mkdir(parents=True, exist_ok=True)
                        stack.append((child_remote, child_local))
                    else:
                        child_local.parent.mkdir(parents=True, exist_ok=True)
                        child_local.write_bytes(sandbox.files.read_bytes(child_remote))

        await asyncio.to_thread(_download_tree)

    async def snapshot(self, name: str | None = None) -> Any:
        """Capture a Codewire snapshot of the active sandbox for branching rollouts."""
        sandbox = self.sandbox
        return await asyncio.to_thread(sandbox.snapshot, name)
