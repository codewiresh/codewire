"""Zero-dependency offline tests for langchain-codewire, runnable in CI.

Exercises ``CodewireSandbox`` and verifies package metadata without requiring
PyPI downloads on the CI policy runner. Uses the real ``deepagents`` and
``codewire`` packages when installed, or minimal in-memory protocol shims
matching their public signatures when running offline.
"""

from __future__ import annotations

import importlib
import sys
import tomllib
import types
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from unittest.mock import MagicMock, patch

PACKAGE_ROOT = Path(__file__).resolve().parents[1]


def _ensure_importable() -> tuple[Any, Any, Any, Any, Any, Any]:
    """Import ``langchain_codewire`` with real deps or minimal offline shims."""
    if str(PACKAGE_ROOT) not in sys.path:
        sys.path.insert(0, str(PACKAGE_ROOT))

    try:
        import codewire.errors as cw_errors
        import codewire.sandbox as cw_sandbox
        import deepagents.backends.protocol as da_proto
        import deepagents.backends.sandbox as da_sandbox
    except ModuleNotFoundError:
        cw_errors = types.ModuleType("codewire.errors")

        class CodewireError(Exception):
            def __init__(
                self,
                status: int,
                detail: str,
                request_id: str = "",
                violations: list[dict[str, str]] | None = None,
                reason: str = "",
            ) -> None:
                self.status = status
                self.detail = detail
                self.request_id = request_id
                self.violations = violations or []
                self.reason = reason
                super().__init__(f"Codewire API error {status}: {detail}")

        class NotFoundError(CodewireError):
            def __init__(self, detail: str, request_id: str = "", violations: Any = None, reason: str = "") -> None:
                super().__init__(404, detail, request_id, violations, reason)

        class PermissionDeniedError(CodewireError):
            def __init__(self, detail: str, request_id: str = "", violations: Any = None, reason: str = "") -> None:
                super().__init__(403, detail, request_id, violations, reason)

        class CodewireTimeoutError(CodewireError):
            def __init__(self, detail: str, request_id: str = "", violations: Any = None, reason: str = "") -> None:
                super().__init__(504, detail, request_id, violations, reason)

        cw_errors.CodewireError = CodewireError  # type: ignore[attr-defined]
        cw_errors.NotFoundError = NotFoundError  # type: ignore[attr-defined]
        cw_errors.PermissionDeniedError = PermissionDeniedError  # type: ignore[attr-defined]
        cw_errors.TimeoutError = CodewireTimeoutError  # type: ignore[attr-defined]

        cw_sandbox = types.ModuleType("codewire.sandbox")

        @dataclass(frozen=True)
        class CommandResult:
            exit_code: int
            stdout: str
            stderr: str

        class Sandbox:
            @classmethod
            def create(cls, **kwargs: Any) -> Any:
                raise NotImplementedError

            @classmethod
            def get(cls, sandbox_id: str, **kwargs: Any) -> Any:
                raise NotImplementedError

        class SandboxSnapshot:
            pass

        cw_sandbox.CommandResult = CommandResult  # type: ignore[attr-defined]
        cw_sandbox.Sandbox = Sandbox  # type: ignore[attr-defined]
        cw_sandbox.SandboxSnapshot = SandboxSnapshot  # type: ignore[attr-defined]

        cw_pkg = types.ModuleType("codewire")
        cw_pkg.errors = cw_errors  # type: ignore[attr-defined]
        cw_pkg.sandbox = cw_sandbox  # type: ignore[attr-defined]

        da_proto = types.ModuleType("deepagents.backends.protocol")

        @dataclass
        class ExecuteResponse:
            output: str
            exit_code: int | None = None
            truncated: bool = False

        @dataclass
        class FileUploadResponse:
            path: str
            error: str | None = None

        @dataclass
        class FileDownloadResponse:
            path: str
            content: bytes | None = None
            error: str | None = None

        @dataclass
        class DeleteResult:
            error: str | None = None
            path: str | None = None

        da_proto.ExecuteResponse = ExecuteResponse  # type: ignore[attr-defined]
        da_proto.FileUploadResponse = FileUploadResponse  # type: ignore[attr-defined]
        da_proto.FileDownloadResponse = FileDownloadResponse  # type: ignore[attr-defined]
        da_proto.DeleteResult = DeleteResult  # type: ignore[attr-defined]
        da_proto.FileOperationError = Literal[  # type: ignore[attr-defined]
            "file_not_found", "permission_denied", "is_directory", "invalid_path"
        ]

        da_sandbox = types.ModuleType("deepagents.backends.sandbox")

        class BaseSandbox:
            def delete(self, file_path: str) -> DeleteResult:
                return DeleteResult(path=file_path)

        da_sandbox.BaseSandbox = BaseSandbox  # type: ignore[attr-defined]

        da_pkg = types.ModuleType("deepagents")
        da_backends = types.ModuleType("deepagents.backends")
        da_backends.protocol = da_proto  # type: ignore[attr-defined]
        da_backends.sandbox = da_sandbox  # type: ignore[attr-defined]
        da_pkg.backends = da_backends  # type: ignore[attr-defined]

        for name, mod in (
            ("codewire", cw_pkg),
            ("codewire.errors", cw_errors),
            ("codewire.sandbox", cw_sandbox),
            ("deepagents", da_pkg),
            ("deepagents.backends", da_backends),
            ("deepagents.backends.protocol", da_proto),
            ("deepagents.backends.sandbox", da_sandbox),
        ):
            sys.modules.setdefault(name, mod)

    lc_mod = importlib.import_module("langchain_codewire")
    lc_sandbox = importlib.import_module("langchain_codewire.sandbox")
    return lc_mod, lc_sandbox, cw_errors, cw_sandbox, da_proto, da_sandbox


class OfflineContractTests(unittest.TestCase):
    def setUp(self) -> None:
        (
            self.lc_mod,
            self.lc_sandbox,
            self.cw_errors,
            self.cw_sandbox,
            self.da_proto,
            self.da_sandbox,
        ) = _ensure_importable()

    def test_pyproject_metadata(self) -> None:
        with (PACKAGE_ROOT / "pyproject.toml").open("rb") as handle:
            manifest = tomllib.load(handle)
        project = manifest["project"]
        self.assertEqual(project["name"], "langchain-codewire")
        self.assertEqual(project["license"], "MIT")
        self.assertEqual(project["license-files"], ["LICENSE"])
        self.assertTrue((PACKAGE_ROOT / "LICENSE").is_file())
        self.assertTrue((PACKAGE_ROOT / "langchain_codewire" / "py.typed").is_file())
        self.assertTrue((PACKAGE_ROOT / "examples" / "deep_agent_quickstart.py").is_file())

    def test_execute_combine_timeout_and_truncation(self) -> None:
        sb = MagicMock()
        sb.id = "env_offline_1"
        sb.commands.run.return_value = self.cw_sandbox.CommandResult(
            exit_code=0, stdout="hello", stderr="warn"
        )
        backend = self.lc_mod.CodewireSandbox(sb, timeout=30, max_output_bytes=8)
        res = backend.execute("echo hello")
        self.assertEqual(res.output, "hello\nwa")
        self.assertEqual(res.exit_code, 0)
        self.assertTrue(res.truncated)

        sb.commands.run.side_effect = self.cw_errors.TimeoutError("timed out", reason="TIMEOUT")
        timed_out = backend.execute("sleep 99")
        self.assertEqual(timed_out.exit_code, 124)
        self.assertIn("30 seconds", timed_out.output)

    def test_upload_batch_fallback_and_download_errors(self) -> None:
        sb = MagicMock()
        sb.id = "env_offline_2"
        sb.files.write_many.side_effect = self.cw_errors.CodewireError(400, "batch refused")

        def write_side_effect(path: str, payload: bytes) -> None:
            if path == "/denied.txt":
                raise self.cw_errors.PermissionDeniedError("denied")

        sb.files.write.side_effect = write_side_effect
        backend = self.lc_mod.CodewireSandbox(sb)

        uploads = backend.upload_files(
            [
                ("relative.txt", b"x"),
                ("/ok.txt", b"ok"),
                ("/denied.txt", b"no"),
            ]
        )
        self.assertEqual(
            uploads,
            [
                self.da_proto.FileUploadResponse(path="relative.txt", error="invalid_path"),
                self.da_proto.FileUploadResponse(path="/ok.txt", error=None),
                self.da_proto.FileUploadResponse(path="/denied.txt", error="permission_denied"),
            ],
        )

        def read_side_effect(path: str) -> bytes:
            if path == "/ok.txt":
                return b"ok"
            if path == "/missing.txt":
                raise self.cw_errors.NotFoundError("not found", reason="FILE_NOT_FOUND")
            if path == "/folder":
                raise self.cw_errors.CodewireError(400, "path is not a regular file", reason="INVALID_PATH")
            raise AssertionError(path)

        sb.files.read_bytes.side_effect = read_side_effect
        sb.files.stat.return_value = {"path": "/folder", "is_dir": True}

        downloads = backend.download_files(["rel.txt", "/ok.txt", "/missing.txt", "/folder"])
        self.assertEqual(
            downloads,
            [
                self.da_proto.FileDownloadResponse(path="rel.txt", content=None, error="invalid_path"),
                self.da_proto.FileDownloadResponse(path="/ok.txt", content=b"ok", error=None),
                self.da_proto.FileDownloadResponse(path="/missing.txt", content=None, error="file_not_found"),
                self.da_proto.FileDownloadResponse(path="/folder", content=None, error="is_directory"),
            ],
        )

    def test_lifecycle_and_delete_non_shadowing(self) -> None:
        sb = MagicMock()
        sb.id = "env_offline_3"
        with patch.object(self.lc_sandbox.Sandbox, "create", return_value=sb):
            with self.lc_mod.CodewireSandbox.create(image="workspace", ttl=120) as backend:
                self.assertEqual(backend.id, "env_offline_3")
                self.assertTrue(hasattr(backend, "delete"))
                # Calling delete(file_path) must not delete the remote sandbox.
                sb.commands.run.return_value = self.cw_sandbox.CommandResult(
                    exit_code=0, stdout="", stderr=""
                )
                backend.delete("/tmp/file.txt")
                sb.delete.assert_not_called()
        sb.delete.assert_called_once()
        sb.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
