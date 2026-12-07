"""LangChain Deep Agents SandboxIntegrationTests conformance suites for CodewireSandbox.

Includes:
- ``TestCodewireSandboxConformance``: runs the complete upstream
  ``SandboxIntegrationTests`` suite against a local-subprocess fake Codewire
  ``Sandbox`` that mirrors Codewire's SDK and ``FileService`` error contracts.
- ``TestCodewireSandboxLive``: runs the exact same ``SandboxIntegrationTests``
  suite against live ``codewire.sh`` when ``CODEWIRE_LIVE_TEST=1`` and
  Codewire credentials are configured.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from codewire.errors import (
    CodewireError,
    NotFoundError,
    TimeoutError as CodewireTimeoutError,
)
from codewire.sandbox import CommandResult
from deepagents.backends.protocol import SandboxBackendProtocol
from langchain_tests.integration_tests import SandboxIntegrationTests

from langchain_codewire import CodewireSandbox


class _LocalCodewireCommands:
    """Local subprocess implementation of ``codewire.Sandbox.commands`` for conformance testing."""

    def __init__(self, root: Path) -> None:
        self._root = root

    def run(
        self,
        cmd: str | Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        **_kwargs: Any,
    ) -> CommandResult:
        argv = ["/bin/sh", "-c", cmd] if isinstance(cmd, str) else list(cmd)
        run_env = os.environ.copy()
        if env:
            run_env.update(env)
        try:
            proc = subprocess.run(
                argv,
                cwd=cwd or str(self._root),
                env=run_env,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise CodewireTimeoutError(
                f"command timed out after {timeout}s", reason="TIMEOUT"
            ) from exc
        return CommandResult(
            exit_code=proc.returncode,
            stdout=proc.stdout.decode("utf-8", errors="replace"),
            stderr=proc.stderr.decode("utf-8", errors="replace"),
        )


class _LocalCodewireFiles:
    """Local filesystem implementation of ``codewire.Sandbox.files`` matching Codewire errors."""

    def write(self, path: str, data: str | bytes) -> None:
        if not path or not path.startswith("/"):
            raise CodewireError(400, "invalid path", reason="INVALID_PATH")
        payload = data.encode("utf-8") if isinstance(data, str) else data
        target = Path(path)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
        except IsADirectoryError as exc:
            raise CodewireError(400, "path is a directory", reason="INVALID_PATH") from exc
        except PermissionError as exc:
            raise CodewireError(
                400, "file path is invalid or denied", reason="INVALID_PATH"
            ) from exc

    def write_many(
        self,
        files: Mapping[str, str | bytes] | Iterable[tuple[str, str | bytes]],
    ) -> list[dict[str, Any]]:
        entries = list(files.items() if isinstance(files, Mapping) else files)
        results: list[dict[str, Any]] = []
        for path, content in entries:
            payload = content.encode("utf-8") if isinstance(content, str) else content
            self.write(path, payload)
            results.append({"path": path, "size": len(payload)})
        return results

    def read_bytes(self, path: str) -> bytes:
        if not path or not path.startswith("/"):
            raise CodewireError(400, "invalid path", reason="INVALID_PATH")
        target = Path(path)
        if not target.exists() and not target.is_symlink():
            raise NotFoundError("file not found", reason="FILE_NOT_FOUND")
        if target.is_dir():
            raise CodewireError(
                400, "path is not a regular file", reason="INVALID_PATH"
            )
        try:
            return target.read_bytes()
        except FileNotFoundError as exc:
            raise NotFoundError("file not found", reason="FILE_NOT_FOUND") from exc
        except PermissionError as exc:
            raise CodewireError(
                400, "file path is invalid or denied", reason="INVALID_PATH"
            ) from exc

    def stat(self, path: str) -> dict[str, Any]:
        target = Path(path)
        if not target.exists() and not target.is_symlink():
            raise NotFoundError("file not found", reason="FILE_NOT_FOUND")
        return {
            "path": path,
            "is_dir": target.is_dir(),
            "size": target.stat().st_size if target.exists() else 0,
        }


class _LocalFakeCodewireSandbox:
    """Minimal stand-in for ``codewire.Sandbox`` executing against an isolated local directory."""

    def __init__(self, root: Path) -> None:
        self.id = "env_local_conformance"
        self._root = root
        self.commands = _LocalCodewireCommands(root)
        self.files = _LocalCodewireFiles()
        self.deleted = False
        self.closed = False

    def delete(self) -> None:
        self.deleted = True

    def close(self) -> None:
        self.closed = True


_DEEPAGENTS_WRITE_OVERWRITE_REASON = (
    "deepagents>=0.7.46 BaseSandbox.write() overwrites existing files; "
    "langchain-tests 1.2.0 still asserts the older error-on-existing contract."
)
_DEEPAGENTS_GLOB_ABSOLUTE_REASON = (
    "deepagents>=0.7.46 BaseSandbox.glob() returns absolute regular-file paths "
    "(excluding directories) for permission deny-rule enforcement; "
    "langchain-tests 1.2.0 still asserts relative paths and directory matches."
)


class _DeepAgentsBaseSandboxCompat(SandboxIntegrationTests):
    """Standard ``SandboxIntegrationTests`` with documented ``xfail`` markers for
    the 7 assertions in ``langchain-tests`` 1.2.0 that predate ``deepagents``
    0.7.46's ``BaseSandbox.write()`` / ``BaseSandbox.glob()`` contract, plus
    explicit checks verifying the current ``deepagents`` 0.7.46 contract.
    """

    @pytest.mark.xfail(reason=_DEEPAGENTS_WRITE_OVERWRITE_REASON)
    def test_write_existing_file_fails(
        self, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str
    ) -> None:
        super().test_write_existing_file_fails(sandbox_backend, sandbox_test_root)

    @pytest.mark.xfail(reason=_DEEPAGENTS_GLOB_ABSOLUTE_REASON)
    def test_glob(
        self, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str
    ) -> None:
        super().test_glob(sandbox_backend, sandbox_test_root)

    @pytest.mark.xfail(reason=_DEEPAGENTS_GLOB_ABSOLUTE_REASON)
    def test_glob_basic_pattern(
        self, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str
    ) -> None:
        super().test_glob_basic_pattern(sandbox_backend, sandbox_test_root)

    @pytest.mark.xfail(reason=_DEEPAGENTS_GLOB_ABSOLUTE_REASON)
    def test_glob_with_directories(
        self, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str
    ) -> None:
        super().test_glob_with_directories(sandbox_backend, sandbox_test_root)

    @pytest.mark.xfail(reason=_DEEPAGENTS_GLOB_ABSOLUTE_REASON)
    def test_glob_hidden_files_explicitly(
        self, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str
    ) -> None:
        super().test_glob_hidden_files_explicitly(sandbox_backend, sandbox_test_root)

    @pytest.mark.xfail(reason=_DEEPAGENTS_GLOB_ABSOLUTE_REASON)
    def test_glob_with_character_class(
        self, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str
    ) -> None:
        super().test_glob_with_character_class(sandbox_backend, sandbox_test_root)

    @pytest.mark.xfail(reason=_DEEPAGENTS_GLOB_ABSOLUTE_REASON)
    def test_glob_with_question_mark(
        self, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str
    ) -> None:
        super().test_glob_with_question_mark(sandbox_backend, sandbox_test_root)

    def test_codewire_write_overwrites_existing_file(
        self, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str
    ) -> None:
        """Verify ``BaseSandbox.write()`` overwrites an existing file cleanly."""
        if not self.has_sync:
            pytest.skip("Sync tests not supported.")
        test_path = self.sandbox_path("overwrite.txt", root_dir=sandbox_test_root)
        assert sandbox_backend.write(test_path, "First content").error is None
        second = sandbox_backend.write(test_path, "Second content")
        assert second.error is None
        assert second.path == test_path
        exec_result = sandbox_backend.execute(f"cat {test_path}")
        assert exec_result.output.strip() == "Second content"

    def test_codewire_glob_returns_absolute_regular_files(
        self, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str
    ) -> None:
        """Verify ``BaseSandbox.glob()`` returns absolute paths for regular files only."""
        if not self.has_sync:
            pytest.skip("Sync tests not supported.")
        base_dir = self.sandbox_path("glob_abs", root_dir=sandbox_test_root)
        sandbox_backend.execute(f"mkdir -p {base_dir}/subdir")
        sandbox_backend.write(f"{base_dir}/a.py", "print('a')")
        sandbox_backend.write(f"{base_dir}/b.txt", "b")
        sandbox_backend.write(f"{base_dir}/.hidden", "h")

        py_matches = sandbox_backend.glob("*.py", path=base_dir)
        assert py_matches.error is None
        assert py_matches.matches == [{"path": f"{base_dir}/a.py", "is_dir": False}]

        all_visible = sandbox_backend.glob("*", path=base_dir)
        assert all_visible.error is None
        assert all_visible.matches == [
            {"path": f"{base_dir}/a.py", "is_dir": False},
            {"path": f"{base_dir}/b.txt", "is_dir": False},
        ]

        hidden = sandbox_backend.glob(".*", path=base_dir)
        assert hidden.error is None
        assert hidden.matches == [{"path": f"{base_dir}/.hidden", "is_dir": False}]


class TestCodewireSandboxConformance(_DeepAgentsBaseSandboxCompat):
    """Run Deep Agents' standard ``SandboxIntegrationTests`` against ``CodewireSandbox``."""

    _root_dir: str = ""

    @property
    def sandbox_root_dir(self) -> str:
        return self._root_dir

    @pytest.fixture(scope="class")
    def sandbox(self) -> Iterator[SandboxBackendProtocol]:
        tmp_dir = Path(tempfile.mkdtemp(prefix="langchain-codewire-conformance-"))
        type(self)._root_dir = f"{tmp_dir}/ops/"
        fake = _LocalFakeCodewireSandbox(tmp_dir)
        backend = CodewireSandbox(fake, delete_on_close=True)  # type: ignore[arg-type]
        try:
            yield backend
        finally:
            backend.close()
            shutil.rmtree(tmp_dir, ignore_errors=True)


@pytest.mark.skipif(
    os.environ.get("CODEWIRE_LIVE_TEST") != "1"
    or not (os.environ.get("CODEWIRE_API_KEY") or os.environ.get("CODEWIRE_JWT_TOKEN")),
    reason="Set CODEWIRE_LIVE_TEST=1 with CODEWIRE_API_KEY or CODEWIRE_JWT_TOKEN to run live conformance tests",
)
class TestCodewireSandboxLive(_DeepAgentsBaseSandboxCompat):
    """Run Deep Agents' standard ``SandboxIntegrationTests`` against live ``codewire.sh``."""

    @property
    def sandbox_root_dir(self) -> str:
        # Codewire FileService confines file RPCs to /workspace; upstream defaults to /tmp.
        return os.environ.get("CODEWIRE_SANDBOX_TEST_ROOT", "/workspace/test_sandbox_ops")

    @pytest.fixture(scope="class")
    def sandbox(self) -> Iterator[SandboxBackendProtocol]:
        image = os.environ.get("CODEWIRE_SANDBOX_IMAGE", "python:3.12-slim")
        backend = CodewireSandbox.create(
            image=image,
            labels={"suite": "langchain-codewire-conformance"},
            delete_on_close=True,
        )
        try:
            yield backend
        finally:
            backend.close()
