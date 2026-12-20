"""Unit tests for the native Python SDK Artifacts client."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from codewire.artifacts import Artifacts
from codewire.errors import CodewireError
from codewire.v1 import artifact_pb2 as pb


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sample_summary(visibility: int = pb.ARTIFACT_VISIBILITY_PRIVATE) -> pb.ArtifactSummary:
    summary = pb.ArtifactSummary(
        id="art_1",
        org_id="org_test",
        creator_user_id="usr_1",
        creator_display_name="Ada",
        title="Report",
        visibility=visibility,
        latest_version=2,
        latest_filename="report.md",
        latest_content_type="text/markdown",
        latest_render_kind=pb.ARTIFACT_RENDER_KIND_MARKDOWN,
        latest_size_bytes=11,
        latest_publisher_label="sdk-python",
        source_environment_id="env_1",
        source_environment_name="dev",
    )
    summary.created_at.FromJsonString("2026-12-19T10:00:00Z")
    summary.updated_at.FromJsonString("2026-12-19T10:05:00Z")
    return summary


def _sample_version(digest: str, size_bytes: int = 11) -> pb.ArtifactVersionInfo:
    version = pb.ArtifactVersionInfo(
        id="ver_2",
        artifact_id="art_1",
        version_number=2,
        filename="report.md",
        content_type="text/markdown",
        render_kind=pb.ARTIFACT_RENDER_KIND_MARKDOWN,
        size_bytes=size_bytes,
        sha256=digest,
        source_environment_id="env_1",
        source_environment_name="dev",
        source_session_id="ses_1",
        publisher_label="sdk-python",
        created_by_user_id="usr_1",
        created_by_display_name="Ada",
        viewer_path="/a/art_1/2",
    )
    version.created_at.FromJsonString("2026-12-19T10:05:00Z")
    version.committed_at.FromJsonString("2026-12-19T10:05:01Z")
    return version


class FakeContext:
    def __init__(self, org_id: str = "org_test") -> None:
        self.transport = self
        self.org_id = org_id
        self.calls: list[tuple[str, object]] = []
        self.chunks: list[tuple[int, bytes]] = []
        self.aborted: list[str] = []
        self.fail_chunk = False
        self.download_frames: list[pb.DownloadArtifactVersionResponse] = []

    def client(self, _client_type: object) -> FakeContext:
        return self

    def close(self) -> None:
        pass

    def begin_artifact_upload(self) -> None:
        pass

    def upload_artifact_chunk(self) -> None:
        pass

    def complete_artifact_upload(self) -> None:
        pass

    def abort_artifact_upload(self) -> None:
        pass

    def get_artifact_version(self) -> None:
        pass

    def download_artifact_version(self) -> None:
        pass

    def list_artifacts(self) -> None:
        pass

    def update_artifact_visibility(self) -> None:
        pass

    def send_artifact_to_sandbox(self) -> None:
        pass

    def delete_artifact(self) -> None:
        pass

    def unary(self, call: object, request: object, *, timeout_ms: int | None = None) -> object:
        name = getattr(call, "__name__")
        self.calls.append((name, request))
        if name == "list_artifacts":
            return pb.ListArtifactsResponse(artifacts=[_sample_summary()])
        if name == "get_artifact_version":
            ver = _sample_version(_sha256(b"hello world"))
            return pb.GetArtifactVersionResponse(
                artifact=_sample_summary(),
                version=ver,
                versions=[ver],
                can_share=True,
                org_name="Acme",
                org_slug="acme",
            )
        if name == "begin_artifact_upload":
            return pb.BeginArtifactUploadResponse(
                upload_id="upl_1",
                artifact_id="art_1",
                version_number=1,
                max_chunk_bytes=6,
            )
        if name == "upload_artifact_chunk":
            if self.fail_chunk:
                raise CodewireError(500, "storage unavailable")
            assert isinstance(request, pb.UploadArtifactChunkRequest)
            self.chunks.append((request.offset, request.data))
            return pb.UploadArtifactChunkResponse(
                upload_id=request.upload_id,
                bytes_received=request.offset + len(request.data),
            )
        if name == "complete_artifact_upload":
            assert isinstance(request, pb.CompleteArtifactUploadRequest)
            return pb.CompleteArtifactUploadResponse(
                artifact=_sample_summary(),
                version=_sample_version(request.expected_sha256, size_bytes=16),
                viewer_path="/a/art_1/1",
                viewer_url="https://codewire.sh/a/art_1/1",
            )
        if name == "abort_artifact_upload":
            assert isinstance(request, pb.AbortArtifactUploadRequest)
            self.aborted.append(request.upload_id)
            return pb.AbortArtifactUploadResponse()
        if name == "update_artifact_visibility":
            assert isinstance(request, pb.UpdateArtifactVisibilityRequest)
            return pb.UpdateArtifactVisibilityResponse(
                artifact=_sample_summary(visibility=request.visibility)
            )
        if name == "send_artifact_to_sandbox":
            assert isinstance(request, pb.SendArtifactToSandboxRequest)
            return pb.SendArtifactToSandboxResponse(
                target_environment_id=request.target_environment_id,
                destination_path=request.destination_path or "/workspace/report.md",
                bytes_written=11,
                sha256=_sha256(b"hello world"),
            )
        if name == "delete_artifact":
            return pb.DeleteArtifactResponse()
        raise AssertionError(f"unexpected RPC {name}")

    def server_stream(self, call: object, request: object, *, timeout_ms: int | None = None):
        self.calls.append((getattr(call, "__name__"), request))
        return iter(self.download_frames)


class ArtifactsTest(unittest.TestCase):
    def test_list_get_visibility_send_and_delete_round_trip(self) -> None:
        ctx = FakeContext()
        artifacts = Artifacts(ctx)  # type: ignore[arg-type]

        listed = artifacts.list(source_environment_id="env_1", limit=20)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["id"], "art_1")
        self.assertEqual(listed[0]["visibility"], "private")
        self.assertEqual(listed[0]["latest_render_kind"], "markdown")
        self.assertEqual(listed[0]["created_at"], "2026-12-19T10:00:00Z")

        detail = artifacts.get("art_1", version=2)
        self.assertTrue(detail["can_share"])
        self.assertEqual(detail["org_slug"], "acme")
        self.assertEqual(detail["version"]["viewer_path"], "/a/art_1/2")

        updated = artifacts.update_visibility("art_1", "org_members")
        self.assertEqual(updated["visibility"], "org_members")

        sent = artifacts.send_to_sandbox(
            "art_1", "env_dest", version=2, destination_path="/workspace/out.md"
        )
        self.assertEqual(sent["bytes_written"], 11)
        self.assertEqual(sent["destination_path"], "/workspace/out.md")

        artifacts.delete("art_1")
        self.assertEqual(
            [name for name, _ in ctx.calls],
            [
                "list_artifacts",
                "get_artifact_version",
                "update_artifact_visibility",
                "send_artifact_to_sandbox",
                "delete_artifact",
            ],
        )

    def test_upload_chunks_and_verifies_sha256_and_upload_file(self) -> None:
        ctx = FakeContext()
        artifacts = Artifacts(ctx)  # type: ignore[arg-type]
        payload = b"0123456789abcdef"

        result = artifacts.upload(
            "data.bin", payload, title="Binary", publisher_label="sdk-python"
        )
        self.assertEqual(result["viewer_path"], "/a/art_1/1")
        self.assertEqual(result["viewer_url"], "https://codewire.sh/a/art_1/1")
        self.assertEqual(
            ctx.chunks,
            [(0, b"012345"), (6, b"6789ab"), (12, b"cdef")],
        )
        complete_req = [req for name, req in ctx.calls if name == "complete_artifact_upload"][0]
        assert isinstance(complete_req, pb.CompleteArtifactUploadRequest)
        self.assertEqual(complete_req.expected_sha256, _sha256(payload))

        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "notes.md"
            file_path.write_text("# Hello", encoding="utf-8")
            file_result = artifacts.upload_file(file_path)
            self.assertEqual(file_result["viewer_path"], "/a/art_1/1")

    def test_upload_aborts_when_chunk_fails(self) -> None:
        ctx = FakeContext()
        ctx.fail_chunk = True
        artifacts = Artifacts(ctx)  # type: ignore[arg-type]

        with self.assertRaises(CodewireError):
            artifacts.upload("fail.txt", b"abcdef")
        self.assertEqual(ctx.aborted, ["upl_1"])

    def test_download_and_download_stream_verify_sha256(self) -> None:
        payload = b"hello artifact stream"
        digest = _sha256(payload)
        ctx = FakeContext()
        ctx.download_frames = [
            pb.DownloadArtifactVersionResponse(info=_sample_version(digest, len(payload))),
            pb.DownloadArtifactVersionResponse(chunk=b"hello "),
            pb.DownloadArtifactVersionResponse(chunk=b"artifact stream"),
        ]
        artifacts = Artifacts(ctx)  # type: ignore[arg-type]

        downloaded = artifacts.download("art_1")
        self.assertEqual(downloaded["version"]["filename"], "report.md")
        self.assertEqual(downloaded["data"], payload)

        stream = artifacts.download_stream("art_1", version=2)
        self.assertEqual(stream.version["sha256"], digest)
        self.assertEqual(list(stream), [b"hello ", b"artifact stream"])

    def test_download_rejects_sha256_mismatch(self) -> None:
        ctx = FakeContext()
        ctx.download_frames = [
            pb.DownloadArtifactVersionResponse(info=_sample_version("0000000000000000", 5)),
            pb.DownloadArtifactVersionResponse(chunk=b"hello"),
        ]
        artifacts = Artifacts(ctx)  # type: ignore[arg-type]

        with self.assertRaisesRegex(CodewireError, "SHA-256 mismatch"):
            artifacts.download("art_1")


if __name__ == "__main__":
    unittest.main()
