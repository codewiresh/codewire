"""Native Artifacts API (`codewire.v1.ArtifactService`) for the Python SDK."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO, Literal, TypedDict

from codewire._context import ConnectContext
from codewire.errors import CodewireError
from codewire.v1 import artifact_pb2 as pb
from codewire.v1.artifact_connect import ArtifactServiceClientSync

DEFAULT_UPLOAD_CHUNK_BYTES = 4 * 1024 * 1024

ArtifactVisibility = Literal["unspecified", "private", "org_members"]
ArtifactWritableVisibility = Literal["private", "org_members"]
ArtifactRenderKind = Literal["unspecified", "markdown", "image", "download"]


class ArtifactSummary(TypedDict, total=False):
    id: str
    org_id: str
    creator_user_id: str
    creator_display_name: str
    title: str
    visibility: ArtifactVisibility
    latest_version: int
    latest_filename: str
    latest_content_type: str
    latest_render_kind: ArtifactRenderKind
    latest_size_bytes: int
    latest_publisher_label: str
    source_environment_id: str
    source_environment_name: str
    created_at: str | None
    updated_at: str | None


class ArtifactVersion(TypedDict, total=False):
    id: str
    artifact_id: str
    version_number: int
    filename: str
    content_type: str
    render_kind: ArtifactRenderKind
    size_bytes: int
    sha256: str
    source_environment_id: str
    source_environment_name: str
    source_session_id: str
    publisher_label: str
    created_by_user_id: str
    created_by_display_name: str
    created_at: str | None
    committed_at: str | None
    viewer_path: str


class ArtifactVersionDetail(TypedDict):
    artifact: ArtifactSummary
    version: ArtifactVersion
    versions: list[ArtifactVersion]
    can_share: bool
    org_name: str
    org_slug: str


class ArtifactUploadResult(TypedDict):
    artifact: ArtifactSummary
    version: ArtifactVersion
    viewer_path: str
    viewer_url: str


class ArtifactDownload(TypedDict):
    version: ArtifactVersion
    data: bytes


class SendArtifactToSandboxResult(TypedDict):
    target_environment_id: str
    destination_path: str
    bytes_written: int
    sha256: str


def _timestamp_iso(ts: object) -> str | None:
    if ts is None:
        return None
    seconds = getattr(ts, "seconds", 0)
    nanos = getattr(ts, "nanos", 0)
    if seconds == 0 and nanos == 0:
        return None
    return ts.ToJsonString()


def _from_proto_visibility(value: int) -> ArtifactVisibility:
    if value == pb.ARTIFACT_VISIBILITY_PRIVATE:
        return "private"
    if value == pb.ARTIFACT_VISIBILITY_ORG_MEMBERS:
        return "org_members"
    return "unspecified"


def _to_proto_visibility(value: ArtifactWritableVisibility) -> int:
    if value == "private":
        return pb.ARTIFACT_VISIBILITY_PRIVATE
    if value == "org_members":
        return pb.ARTIFACT_VISIBILITY_ORG_MEMBERS
    raise ValueError(f"invalid artifact visibility: {value!r}")


def _from_proto_render_kind(value: int) -> ArtifactRenderKind:
    if value == pb.ARTIFACT_RENDER_KIND_MARKDOWN:
        return "markdown"
    if value == pb.ARTIFACT_RENDER_KIND_IMAGE:
        return "image"
    if value == pb.ARTIFACT_RENDER_KIND_DOWNLOAD:
        return "download"
    return "unspecified"


def artifact_summary_to_dict(summary: pb.ArtifactSummary) -> ArtifactSummary:
    return {
        "id": summary.id,
        "org_id": summary.org_id,
        "creator_user_id": summary.creator_user_id,
        "creator_display_name": summary.creator_display_name,
        "title": summary.title,
        "visibility": _from_proto_visibility(summary.visibility),
        "latest_version": summary.latest_version,
        "latest_filename": summary.latest_filename,
        "latest_content_type": summary.latest_content_type,
        "latest_render_kind": _from_proto_render_kind(summary.latest_render_kind),
        "latest_size_bytes": summary.latest_size_bytes,
        "latest_publisher_label": summary.latest_publisher_label,
        "source_environment_id": summary.source_environment_id,
        "source_environment_name": summary.source_environment_name,
        "created_at": _timestamp_iso(summary.created_at) if summary.HasField("created_at") else None,
        "updated_at": _timestamp_iso(summary.updated_at) if summary.HasField("updated_at") else None,
    }


def artifact_version_to_dict(version: pb.ArtifactVersionInfo) -> ArtifactVersion:
    return {
        "id": version.id,
        "artifact_id": version.artifact_id,
        "version_number": version.version_number,
        "filename": version.filename,
        "content_type": version.content_type,
        "render_kind": _from_proto_render_kind(version.render_kind),
        "size_bytes": version.size_bytes,
        "sha256": version.sha256,
        "source_environment_id": version.source_environment_id,
        "source_environment_name": version.source_environment_name,
        "source_session_id": version.source_session_id,
        "publisher_label": version.publisher_label,
        "created_by_user_id": version.created_by_user_id,
        "created_by_display_name": version.created_by_display_name,
        "created_at": _timestamp_iso(version.created_at) if version.HasField("created_at") else None,
        "committed_at": (
            _timestamp_iso(version.committed_at) if version.HasField("committed_at") else None
        ),
        "viewer_path": version.viewer_path,
    }


def _coerce_bytes(data: bytes | bytearray | memoryview | str | BinaryIO) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    if hasattr(data, "read"):
        raw = data.read()
        if isinstance(raw, str):
            return raw.encode("utf-8")
        return bytes(raw)
    raise TypeError(f"unsupported artifact payload type: {type(data).__name__}")


class ArtifactDownloadStream:
    """Streaming artifact download with upfront metadata and SHA-256 verification."""

    def __init__(
        self,
        version: ArtifactVersion,
        frames: Iterator[pb.DownloadArtifactVersionResponse],
        first_chunk: bytes | None = None,
    ) -> None:
        self.version = version
        self._frames = frames
        self._first_chunk = first_chunk

    def __iter__(self) -> Iterator[bytes]:
        hasher = hashlib.sha256()
        if self._first_chunk is not None:
            chunk = self._first_chunk
            self._first_chunk = None
            hasher.update(chunk)
            yield chunk
        for frame in self._frames:
            if frame.WhichOneof("payload") == "chunk":
                hasher.update(frame.chunk)
                yield frame.chunk
        expected = self.version.get("sha256", "")
        if expected:
            actual = hasher.hexdigest()
            if actual != expected:
                raise CodewireError(
                    500,
                    f"downloaded artifact SHA-256 mismatch: expected {expected}, got {actual}",
                )

    def read_all(self) -> bytes:
        return b"".join(self)


class Artifacts:
    """Native Artifacts service handle (`list`, `get`, `upload`, `upload_file`,
    `download`, `download_stream`, `update_visibility`, `send_to_sandbox`,
    `delete`)."""

    def __init__(self, context: ConnectContext) -> None:
        self._context = context
        self._client = context.transport.client(ArtifactServiceClientSync)

    def close(self) -> None:
        self._client.close()

    def _resolve_org(self, org_id: str | None) -> str:
        if org_id is not None:
            return org_id
        return self._context.org_id or ""

    def list(
        self,
        *,
        org_id: str | None = None,
        source_environment_id: str = "",
        limit: int = 0,
    ) -> list[ArtifactSummary]:
        """List artifacts visible to the caller in an enabled organization."""
        response = self._context.unary(
            self._client.list_artifacts,
            pb.ListArtifactsRequest(
                org_id=self._resolve_org(org_id),
                source_environment_id=source_environment_id,
                limit=limit,
            ),
        )
        return [artifact_summary_to_dict(item) for item in response.artifacts]

    def get(self, artifact_id: str, *, version: int = 0) -> ArtifactVersionDetail:
        """Get metadata, provenance, and committed version list for one artifact version."""
        response = self._context.unary(
            self._client.get_artifact_version,
            pb.GetArtifactVersionRequest(
                artifact_id=artifact_id,
                version_number=version,
            ),
        )
        if not response.HasField("artifact") or not response.HasField("version"):
            raise RuntimeError("get_artifact_version response omitted artifact or version")
        return {
            "artifact": artifact_summary_to_dict(response.artifact),
            "version": artifact_version_to_dict(response.version),
            "versions": [artifact_version_to_dict(v) for v in response.versions],
            "can_share": response.can_share,
            "org_name": response.org_name,
            "org_slug": response.org_slug,
        }

    def upload(
        self,
        filename: str,
        data: bytes | bytearray | memoryview | str | BinaryIO,
        *,
        org_id: str | None = None,
        artifact_id: str = "",
        title: str = "",
        content_type_hint: str = "",
        publisher_label: str = "",
        session_id: str = "",
    ) -> ArtifactUploadResult:
        """Upload an artifact atomically with chunking, SHA-256 verification, and abort-on-failure."""
        payload = _coerce_bytes(data)
        digest = hashlib.sha256(payload).hexdigest()

        begin = self._context.unary(
            self._client.begin_artifact_upload,
            pb.BeginArtifactUploadRequest(
                org_id=self._resolve_org(org_id),
                artifact_id=artifact_id,
                filename=filename,
                title=title,
                expected_size_bytes=len(payload),
                content_type_hint=content_type_hint,
                publisher_label=publisher_label,
                session_id=session_id,
            ),
        )
        upload_id = begin.upload_id
        chunk_size = (
            begin.max_chunk_bytes if begin.max_chunk_bytes > 0 else DEFAULT_UPLOAD_CHUNK_BYTES
        )

        try:
            for offset in range(0, len(payload), chunk_size):
                self._context.unary(
                    self._client.upload_artifact_chunk,
                    pb.UploadArtifactChunkRequest(
                        upload_id=upload_id,
                        offset=offset,
                        data=payload[offset : offset + chunk_size],
                    ),
                )

            completed = self._context.unary(
                self._client.complete_artifact_upload,
                pb.CompleteArtifactUploadRequest(
                    upload_id=upload_id,
                    expected_sha256=digest,
                ),
            )
        except Exception:
            try:
                self._context.unary(
                    self._client.abort_artifact_upload,
                    pb.AbortArtifactUploadRequest(upload_id=upload_id),
                )
            except Exception:
                pass
            raise

        if not completed.HasField("artifact") or not completed.HasField("version"):
            raise RuntimeError("complete_artifact_upload response omitted artifact or version")
        return {
            "artifact": artifact_summary_to_dict(completed.artifact),
            "version": artifact_version_to_dict(completed.version),
            "viewer_path": completed.viewer_path,
            "viewer_url": completed.viewer_url,
        }

    def upload_file(
        self,
        path: str | os.PathLike[str],
        *,
        filename: str | None = None,
        org_id: str | None = None,
        artifact_id: str = "",
        title: str = "",
        content_type_hint: str = "",
        publisher_label: str = "",
        session_id: str = "",
    ) -> ArtifactUploadResult:
        """Upload a local regular file as an artifact."""
        file_path = Path(path)
        return self.upload(
            filename or file_path.name,
            file_path.read_bytes(),
            org_id=org_id,
            artifact_id=artifact_id,
            title=title,
            content_type_hint=content_type_hint,
            publisher_label=publisher_label,
            session_id=session_id,
        )

    def download_stream(
        self, artifact_id: str, *, version: int = 0
    ) -> ArtifactDownloadStream:
        """Stream one committed artifact version with upfront metadata and SHA-256 verification."""
        frames = iter(
            self._context.server_stream(
                self._client.download_artifact_version,
                pb.DownloadArtifactVersionRequest(
                    artifact_id=artifact_id,
                    version_number=version,
                ),
            )
        )
        version_info: ArtifactVersion | None = None
        first_chunk: bytes | None = None
        for frame in frames:
            kind = frame.WhichOneof("payload")
            if kind == "info":
                version_info = artifact_version_to_dict(frame.info)
                break
            if kind == "chunk":
                first_chunk = frame.chunk
                break
        if version_info is None:
            raise RuntimeError("artifact download stream omitted metadata header")
        return ArtifactDownloadStream(version_info, frames, first_chunk=first_chunk)

    def download(self, artifact_id: str, *, version: int = 0) -> ArtifactDownload:
        """Download one committed artifact version into memory and verify its SHA-256 digest."""
        stream = self.download_stream(artifact_id, version=version)
        return {
            "version": stream.version,
            "data": stream.read_all(),
        }

    def update_visibility(
        self, artifact_id: str, visibility: ArtifactWritableVisibility
    ) -> ArtifactSummary:
        """Change an artifact's visibility between private and organization members."""
        response = self._context.unary(
            self._client.update_artifact_visibility,
            pb.UpdateArtifactVisibilityRequest(
                artifact_id=artifact_id,
                visibility=_to_proto_visibility(visibility),
            ),
        )
        if not response.HasField("artifact"):
            raise RuntimeError("update_artifact_visibility response omitted artifact")
        return artifact_summary_to_dict(response.artifact)

    def send_to_sandbox(
        self,
        artifact_id: str,
        target_environment_id: str,
        *,
        version: int = 0,
        destination_path: str = "",
    ) -> SendArtifactToSandboxResult:
        """Stream one committed artifact version into a running Sandbox."""
        response = self._context.unary(
            self._client.send_artifact_to_sandbox,
            pb.SendArtifactToSandboxRequest(
                artifact_id=artifact_id,
                version_number=version,
                target_environment_id=target_environment_id,
                destination_path=destination_path,
            ),
        )
        return {
            "target_environment_id": response.target_environment_id,
            "destination_path": response.destination_path,
            "bytes_written": response.bytes_written,
            "sha256": response.sha256,
        }

    def delete(self, artifact_id: str) -> None:
        """Permanently delete an artifact and all of its versions."""
        self._context.unary(
            self._client.delete_artifact,
            pb.DeleteArtifactRequest(artifact_id=artifact_id),
        )
