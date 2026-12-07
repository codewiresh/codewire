"""Unit tests for CodewireSandbox."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from codewire.errors import (
    CodewireError,
    NotFoundError,
    PermissionDeniedError,
    TimeoutError as CodewireTimeoutError,
)
from codewire.sandbox import CommandResult
from deepagents.backends.protocol import (
    DeleteResult,
    ExecuteResponse,
    FileDownloadResponse,
    FileUploadResponse,
    SandboxBackendProtocol,
)
from deepagents.backends.sandbox import BaseSandbox

from langchain_codewire import DEFAULT_EXECUTE_TIMEOUT, CodewireSandbox, __version__


@dataclass
class _FakeSnapshot:
    id: str = "snap_123"
    name: str = "checkpoint"


def _make_mock_sandbox(sandbox_id: str = "env_test_123") -> MagicMock:
    sandbox = MagicMock()
    sandbox.id = sandbox_id
    sandbox.commands = MagicMock()
    sandbox.files = MagicMock()
    sandbox.snapshot.return_value = _FakeSnapshot()
    return sandbox


class TestCodewireSandboxInitAndProperties:
    def test_protocol_conformance_and_properties(self) -> None:
        sb = _make_mock_sandbox("env_abc")
        backend = CodewireSandbox(sb)

        assert isinstance(backend, BaseSandbox)
        assert isinstance(backend, SandboxBackendProtocol)
        assert backend.id == "env_abc"
        assert backend.sandbox is sb
        assert "env_abc" in repr(backend)
        assert __version__

    def test_keyword_sandbox_argument(self) -> None:
        sb = _make_mock_sandbox("env_kw")
        backend = CodewireSandbox(sandbox=sb, timeout=120)
        assert backend.id == "env_kw"
        assert "120" in repr(backend)

    @pytest.mark.parametrize("bad_timeout", [-1, True, False, 1.5, "10"])
    def test_invalid_default_timeout_rejected(self, bad_timeout: Any) -> None:
        sb = _make_mock_sandbox()
        with pytest.raises(ValueError, match="timeout"):
            CodewireSandbox(sb, timeout=bad_timeout)

    @pytest.mark.parametrize("bad_cap", [0, -10, True, 1.5])
    def test_invalid_max_output_bytes_rejected(self, bad_cap: Any) -> None:
        sb = _make_mock_sandbox()
        with pytest.raises(ValueError, match="max_output_bytes"):
            CodewireSandbox(sb, max_output_bytes=bad_cap)


class TestExecute:
    def test_stdout_only(self) -> None:
        sb = _make_mock_sandbox()
        sb.commands.run.return_value = CommandResult(exit_code=0, stdout="hello\n", stderr="")
        backend = CodewireSandbox(sb, timeout=60, cwd="/workspace", env={"FOO": "bar"})

        res = backend.execute("echo hello")

        assert res == ExecuteResponse(output="hello\n", exit_code=0, truncated=False)
        sb.commands.run.assert_called_once_with(
            "echo hello",
            cwd="/workspace",
            env={"FOO": "bar"},
            timeout=60.0,
        )

    def test_combines_stdout_and_stderr_cleanly(self) -> None:
        sb = _make_mock_sandbox()
        sb.commands.run.return_value = CommandResult(exit_code=2, stdout="out", stderr="err")
        backend = CodewireSandbox(sb)

        res = backend.execute("cmd")
        assert res == ExecuteResponse(output="out\nerr", exit_code=2, truncated=False)

        sb.commands.run.return_value = CommandResult(exit_code=2, stdout="out\n", stderr="err\n")
        res2 = backend.execute("cmd")
        assert res2 == ExecuteResponse(output="out\nerr\n", exit_code=2, truncated=False)

        sb.commands.run.return_value = CommandResult(exit_code=1, stdout="", stderr="only err\n")
        res3 = backend.execute("cmd")
        assert res3 == ExecuteResponse(output="only err\n", exit_code=1, truncated=False)

    def test_timeout_override_and_zero_disables_timeout(self) -> None:
        sb = _make_mock_sandbox()
        sb.commands.run.return_value = CommandResult(exit_code=0, stdout="ok", stderr="")
        backend = CodewireSandbox(sb, timeout=300)

        backend.execute("echo 1", timeout=15)
        assert sb.commands.run.call_args.kwargs["timeout"] == 15.0

        backend.execute("echo 2", timeout=0)
        assert sb.commands.run.call_args.kwargs["timeout"] is None

    def test_timeout_error_returns_exit_code_124(self) -> None:
        sb = _make_mock_sandbox()
        sb.commands.run.side_effect = CodewireTimeoutError("deadline exceeded", reason="TIMEOUT")
        backend = CodewireSandbox(sb, timeout=45)

        res = backend.execute("sleep 999")
        assert res == ExecuteResponse(
            output="Command timed out after 45 seconds",
            exit_code=124,
            truncated=False,
        )

        res_unbounded = backend.execute("sleep 999", timeout=0)
        assert res_unbounded == ExecuteResponse(
            output="Command timed out",
            exit_code=124,
            truncated=False,
        )

    def test_empty_command_short_circuits(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)

        res = backend.execute("   ")
        assert res == ExecuteResponse(output="", exit_code=0, truncated=False)
        sb.commands.run.assert_not_called()

    def test_invalid_command_type_and_timeout_raise(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)

        with pytest.raises(TypeError, match="command"):
            backend.execute(["echo", "hi"])  # type: ignore[arg-type]

        with pytest.raises(ValueError, match="timeout"):
            backend.execute("echo hi", timeout=-5)

    def test_max_output_bytes_truncation(self) -> None:
        sb = _make_mock_sandbox()
        sb.commands.run.return_value = CommandResult(exit_code=0, stdout="abcdef", stderr="")
        backend = CodewireSandbox(sb, max_output_bytes=4)

        res = backend.execute("printf abcdef")
        assert res == ExecuteResponse(output="abcd", exit_code=0, truncated=True)

        sb.commands.run.return_value = CommandResult(exit_code=0, stdout="ab", stderr="")
        res_short = backend.execute("printf ab")
        assert res_short == ExecuteResponse(output="ab", exit_code=0, truncated=False)

    async def test_aexecute_forwards_timeout(self) -> None:
        sb = _make_mock_sandbox()
        sb.commands.run.return_value = CommandResult(exit_code=0, stdout="async-ok", stderr="")
        backend = CodewireSandbox(sb)

        res = await backend.aexecute("echo async-ok", timeout=12)
        assert res == ExecuteResponse(output="async-ok", exit_code=0, truncated=False)
        assert sb.commands.run.call_args.kwargs["timeout"] == 12.0


class TestUploadFiles:
    def test_empty_list(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)
        assert backend.upload_files([]) == []
        sb.files.write.assert_not_called()
        sb.files.write_many.assert_not_called()

    def test_single_file_uses_write(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)

        res = backend.upload_files([("/workspace/a.txt", b"hello")])
        assert res == [FileUploadResponse(path="/workspace/a.txt", error=None)]
        sb.files.write.assert_called_once_with("/workspace/a.txt", b"hello")
        sb.files.write_many.assert_not_called()

    def test_multiple_unique_files_batch_via_write_many(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)

        files = [
            ("/workspace/a.txt", b"one"),
            ("relative.txt", b"bad"),
            ("/workspace/b.txt", b"two"),
        ]
        res = backend.upload_files(files)

        assert res == [
            FileUploadResponse(path="/workspace/a.txt", error=None),
            FileUploadResponse(path="relative.txt", error="invalid_path"),
            FileUploadResponse(path="/workspace/b.txt", error=None),
        ]
        sb.files.write_many.assert_called_once_with(
            [("/workspace/a.txt", b"one"), ("/workspace/b.txt", b"two")]
        )
        sb.files.write.assert_not_called()

    def test_batch_failure_falls_back_to_per_file_for_partial_success(self) -> None:
        sb = _make_mock_sandbox()
        sb.files.write_many.side_effect = CodewireError(400, "batch rejected")

        def write_side_effect(path: str, payload: bytes) -> None:
            if path == "/readonly/fail.txt":
                raise PermissionDeniedError("cannot write")

        sb.files.write.side_effect = write_side_effect
        backend = CodewireSandbox(sb)

        res = backend.upload_files(
            [
                ("/workspace/ok.txt", b"ok"),
                ("/readonly/fail.txt", b"nope"),
            ]
        )
        assert res == [
            FileUploadResponse(path="/workspace/ok.txt", error=None),
            FileUploadResponse(path="/readonly/fail.txt", error="permission_denied"),
        ]
        assert sb.files.write.call_count == 2

    def test_duplicate_paths_write_sequentially(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)

        res = backend.upload_files(
            [("/workspace/dup.txt", b"first"), ("/workspace/dup.txt", b"second")]
        )
        assert res == [
            FileUploadResponse(path="/workspace/dup.txt", error=None),
            FileUploadResponse(path="/workspace/dup.txt", error=None),
        ]
        sb.files.write_many.assert_not_called()
        assert sb.files.write.call_count == 2

    def test_invalid_paths_and_error_mapping(self) -> None:
        sb = _make_mock_sandbox()
        sb.files.write.side_effect = [
            CodewireError(400, "path is a directory"),
            CodewireError(500, "internal failure"),
        ]
        backend = CodewireSandbox(sb)

        res = backend.upload_files(
            [
                ("", b""),
                ("rel/path.txt", b"x"),
                ("/bad\x00path", b"x"),
                ("/dir", b"x"),
                ("/boom", b"x"),
            ]
        )
        # write_many fails or is skipped; here write_many runs for the 2 valid entries
        # unless it raises, so test per-file explicitly when write_many raises:
        assert res[0] == FileUploadResponse(path="", error="invalid_path")
        assert res[1] == FileUploadResponse(path="rel/path.txt", error="invalid_path")
        assert res[2] == FileUploadResponse(path="/bad\x00path", error="invalid_path")

        sb2 = _make_mock_sandbox()
        sb2.files.write_many.side_effect = CodewireError(400, "refused")
        sb2.files.write.side_effect = [
            CodewireError(400, "path is a directory"),
            CodewireError(500, "internal failure"),
        ]
        backend2 = CodewireSandbox(sb2)
        res2 = backend2.upload_files([("/dir", b"x"), ("/boom", b"x")])
        assert res2 == [
            FileUploadResponse(path="/dir", error="is_directory"),
            FileUploadResponse(path="/boom", error="internal failure"),
        ]

    def test_bytearray_and_memoryview_coercion(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)

        res = backend.upload_files([("/workspace/buf.bin", bytearray(b"\x00\x01"))])
        assert res == [FileUploadResponse(path="/workspace/buf.bin", error=None)]
        sb.files.write.assert_called_once_with("/workspace/buf.bin", b"\x00\x01")

        with pytest.raises(TypeError, match="bytes"):
            backend.upload_files([("/workspace/str.txt", "not bytes")])  # type: ignore[list-item]

    async def test_aupload_files(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)

        res = await backend.aupload_files([("/workspace/async.txt", b"data")])
        assert res == [FileUploadResponse(path="/workspace/async.txt", error=None)]


class TestDownloadFiles:
    def test_download_success_and_error_mapping(self) -> None:
        sb = _make_mock_sandbox()

        def read_bytes_side_effect(path: str) -> bytes:
            if path == "/workspace/ok.bin":
                return b"\x00\xffhello"
            if path == "/workspace/missing.txt":
                raise NotFoundError("file not found", reason="FILE_NOT_FOUND")
            if path == "/workspace/env-gone.txt":
                raise NotFoundError("environment not found", reason="ENVIRONMENT_NOT_FOUND")
            if path == "/workspace/secret.txt":
                raise PermissionDeniedError("denied", reason="PERMISSION_DENIED")
            if path == "/workspace/dir":
                raise CodewireError(400, "path is not a regular file", reason="INVALID_PATH")
            if path == "/workspace/fifo":
                raise CodewireError(400, "path is not a regular file", reason="INVALID_PATH")
            if path == "/workspace/denied400.txt":
                raise CodewireError(400, "file path is invalid or denied", reason="INVALID_PATH")
            raise AssertionError(f"unexpected path: {path}")

        def stat_side_effect(path: str) -> dict[str, Any]:
            return {"path": path, "is_dir": path == "/workspace/dir"}

        sb.files.read_bytes.side_effect = read_bytes_side_effect
        sb.files.stat.side_effect = stat_side_effect
        backend = CodewireSandbox(sb)

        res = backend.download_files(
            [
                "relative.txt",
                "/workspace/ok.bin",
                "/workspace/missing.txt",
                "/workspace/env-gone.txt",
                "/workspace/secret.txt",
                "/workspace/dir",
                "/workspace/fifo",
                "/workspace/denied400.txt",
            ]
        )

        assert res == [
            FileDownloadResponse(path="relative.txt", content=None, error="invalid_path"),
            FileDownloadResponse(path="/workspace/ok.bin", content=b"\x00\xffhello", error=None),
            FileDownloadResponse(path="/workspace/missing.txt", content=None, error="file_not_found"),
            FileDownloadResponse(path="/workspace/env-gone.txt", content=None, error="environment not found"),
            FileDownloadResponse(path="/workspace/secret.txt", content=None, error="permission_denied"),
            FileDownloadResponse(path="/workspace/dir", content=None, error="is_directory"),
            FileDownloadResponse(path="/workspace/fifo", content=None, error="invalid_path"),
            FileDownloadResponse(path="/workspace/denied400.txt", content=None, error="invalid_path"),
        ]

    async def test_adownload_files(self) -> None:
        sb = _make_mock_sandbox()
        sb.files.read_bytes.return_value = b"payload"
        backend = CodewireSandbox(sb)

        res = await backend.adownload_files(["/workspace/a.txt"])
        assert res == [
            FileDownloadResponse(path="/workspace/a.txt", content=b"payload", error=None)
        ]


class TestLifecycleAndHelpers:
    def test_create_forwards_options_and_deletes_on_context_exit(self) -> None:
        sb = _make_mock_sandbox("env_created")
        with patch("langchain_codewire.sandbox.Sandbox.create", return_value=sb) as mock_create:
            with CodewireSandbox.create(
                image="workspace",
                ttl=600,
                network_policy="allow-pypi",
                labels={"role": "agent"},
                snapshot="snap_base",
                profile="work",
                confirm_personal_credentials=True,
                command_timeout=120,
                command_cwd="/workspace/repo",
            ) as backend:
                assert backend.id == "env_created"
                mock_create.assert_called_once()
                kwargs = mock_create.call_args.kwargs
                assert kwargs["image"] == "workspace"
                assert kwargs["timeout"] == 600
                assert kwargs["network_policy"] == "allow-pypi"
                assert kwargs["labels"] == {"role": "agent"}
                assert kwargs["snapshot"] == "snap_base"
                assert kwargs["profile"] == "work"
                assert kwargs["confirm_personal_credentials"] is True

        sb.delete.assert_called_once()
        sb.close.assert_called_once()

    def test_create_validates_command_timeout_before_provisioning(self) -> None:
        with patch("langchain_codewire.sandbox.Sandbox.create") as mock_create:
            with pytest.raises(ValueError, match="command_timeout"):
                CodewireSandbox.create(image="workspace", command_timeout=-1)
            mock_create.assert_not_called()

    def test_from_id_does_not_delete_on_close_by_default(self) -> None:
        sb = _make_mock_sandbox("env_existing")
        with patch("langchain_codewire.sandbox.Sandbox.get", return_value=sb) as mock_get:
            with CodewireSandbox.from_id("env_existing", timeout=90) as backend:
                assert backend.id == "env_existing"
                mock_get.assert_called_once()

        sb.delete.assert_not_called()
        sb.close.assert_called_once()

    def test_terminate_is_idempotent_and_closes_on_delete_error(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)
        backend.terminate()
        backend.terminate()
        sb.delete.assert_called_once()
        assert sb.close.call_count == 2

        sb_err = _make_mock_sandbox()
        sb_err.delete.side_effect = CodewireError(500, "delete failed")
        backend_err = CodewireSandbox(sb_err)
        with pytest.raises(CodewireError, match="delete failed"):
            backend_err.terminate()
        sb_err.close.assert_called_once()

    def test_snapshot_start_stop_delegate(self) -> None:
        sb = _make_mock_sandbox()
        backend = CodewireSandbox(sb)

        snap = backend.snapshot(name="after-install")
        assert snap.id == "snap_123"
        sb.snapshot.assert_called_once_with(name="after-install")

        backend.stop()
        sb.stop.assert_called_once()
        backend.start()
        sb.start.assert_called_once()

    def test_base_sandbox_delete_file_method_is_preserved(self) -> None:
        sb = _make_mock_sandbox()
        sb.commands.run.return_value = CommandResult(exit_code=0, stdout="", stderr="")
        backend = CodewireSandbox(sb)

        res = backend.delete("/tmp/example.txt")
        assert isinstance(res, DeleteResult)
        assert res == DeleteResult(path="/tmp/example.txt")
        sb.delete.assert_not_called()

    def test_default_timeout_constant(self) -> None:
        assert DEFAULT_EXECUTE_TIMEOUT == 1800
