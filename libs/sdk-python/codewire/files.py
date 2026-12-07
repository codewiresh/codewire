from __future__ import annotations

import os
import secrets
from collections.abc import Iterable, Iterator, Mapping
from typing import BinaryIO

from codewire._context import ConnectContext
from codewire._convert import file_entry_to_dict, proto_to_dict
from codewire.errors import CodewireError
from codewire.v1.file_connect import FileServiceClientSync
from codewire.v1.file_pb2 import (
    DownloadFileRequest,
    ListFilesRequest,
    MkdirRequest,
    RemoveRequest,
    StatFileRequest,
    UploadFileHeader,
    UploadFilePartHeader,
    UploadFilePartRequest,
    UploadFileRequest,
    WriteFile,
    WriteFilesRequest,
)

# The ErrorInfo reason the platform gives a missing file, as distinct from a
# missing organization or environment.
_FILE_NOT_FOUND = "FILE_NOT_FOUND"
UPLOAD_CHUNK_BYTES = 512 * 1024
# Maximum bytes sent per UploadFile or UploadFilePart request (64 MiB), well
# under the 100 MiB edge body cap.
UPLOAD_PART_BYTES = 64 * 1024 * 1024


class Files:
    """Typed FileService operations for one environment."""

    def __init__(
        self,
        context: ConnectContext,
        environment_id: str,
        *,
        part_bytes: int = UPLOAD_PART_BYTES,
    ):
        self._context = context
        self._environment_id = environment_id
        # Send uncompressed requests on FileService so WriteFiles carries an
        # exact Content-Length with identity encoding (the server's body-budget
        # admission charges compressed WriteFiles calls at the 26.6 MiB max
        # message size, refusing concurrency >= 3 per account) and large
        # UploadFile/UploadFilePart streams skip client-side gzip overhead.
        self._client = context.transport.client(
            FileServiceClientSync, send_compression=None
        )
        self._part_bytes = part_bytes

    def list(self, path: str = "/") -> list[dict]:
        request = ListFilesRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            path=path,
        )
        values: list[dict] = []
        while True:
            response = self._context.unary(self._client.list_files, request)
            values.extend(file_entry_to_dict(entry) for entry in response.entries)
            if not response.next_page_token:
                return values
            request.page_token = response.next_page_token

    def stat(self, path: str) -> dict:
        """Return the entry ``list`` shows for ``path``, without listing its
        folder; a final symlink is described as itself. A missing path raises
        ``CodewireError`` with status 404."""
        request = StatFileRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            path=path,
        )
        response = self._context.unary(self._client.stat_file, request)
        return file_entry_to_dict(response.entry)

    def exists(self, path: str) -> bool:
        """Whether ``path`` exists. Only a missing file (404 with reason
        FILE_NOT_FOUND) is False; any other failure, such as an unknown
        organization, is raised."""
        try:
            self.stat(path)
        except CodewireError as error:
            if error.status == 404 and error.reason == _FILE_NOT_FOUND:
                return False
            raise
        return True

    def mkdir(self, path: str, *, parents: bool = True, mode: int = 0) -> str:
        """Create a directory at ``path``. When ``parents`` is True (default),
        creates missing parent directories and succeeds if ``path`` already
        exists as a directory."""
        request = MkdirRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            path=path,
            parents=parents,
            mode=mode,
        )
        response = self._context.unary(self._client.mkdir, request)
        return response.path

    def remove(
        self, path: str, *, recursive: bool = False, force: bool = False
    ) -> None:
        """Remove a file, symlink, or directory. When ``recursive`` is True,
        removes directories and their contents without following symlinks; when
        ``force`` is True, succeeds when ``path`` does not exist."""
        request = RemoveRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            path=path,
            recursive=recursive,
            force=force,
        )
        self._context.unary(self._client.remove, request)

    def write_many(
        self, files: Mapping[str, bytes] | Iterable[tuple[str, bytes]]
    ) -> list[dict]:
        """Write every file in one call, at most 1,000 files and 16 MiB in
        all, each as ``upload`` writes one: missing parent folders are made,
        the mode is 0644 and an existing file is replaced. No file is put in
        place until every file is staged. ``files`` maps each path to its
        bytes, or is a list of ``(path, bytes)`` pairs. Returns each file's
        ``path`` and ``size`` in the order given. A request that breaks a rule
        is refused whole with ``CodewireError`` status 400; a larger batch is
        not split."""
        pairs = files.items() if isinstance(files, Mapping) else files
        request = WriteFilesRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            files=[WriteFile(path=path, content=content) for path, content in pairs],
        )
        response = self._context.unary(self._client.write_files, request)
        return [proto_to_dict(file) for file in response.files]

    def upload(
        self, src: bytes | bytearray | memoryview | BinaryIO, remote_path: str
    ) -> None:
        """Upload bytes or a binary stream to ``remote_path``. Payloads larger
        than 64 MiB (or non-seekable streams) are transparently uploaded in
        64 MiB ``UploadFilePart`` requests without buffering the entire file."""
        if isinstance(src, (bytes, bytearray, memoryview)):
            view = memoryview(src)
            if len(view) <= self._part_bytes:
                self._context.client_stream(
                    self._client.upload_file,
                    self._upload_bytes_requests(view, remote_path),
                )
                return
            self._upload_bytes_in_parts(view, remote_path)
            return

        remaining = _remaining_stream_size(src)
        if remaining is not None and remaining <= self._part_bytes:
            self._context.client_stream(
                self._client.upload_file,
                self._upload_stream_requests(src, remote_path),
            )
            return
        self._upload_stream_in_parts(src, remote_path, remaining)

    def download(self, remote_path: str) -> bytes:
        request = DownloadFileRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=self._environment_id,
            path=remote_path,
        )
        return b"".join(
            response.chunk
            for response in self._context.server_stream(
                self._client.download_file, request
            )
            if response.WhichOneof("payload") == "chunk"
        )

    def _upload_bytes_requests(
        self, data: memoryview, remote_path: str
    ) -> Iterator[UploadFileRequest]:
        yield UploadFileRequest(
            header=UploadFileHeader(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                path=remote_path,
            )
        )
        for offset in range(0, len(data), UPLOAD_CHUNK_BYTES):
            yield UploadFileRequest(
                chunk=bytes(data[offset : offset + UPLOAD_CHUNK_BYTES])
            )

    def _upload_stream_requests(
        self, src: BinaryIO, remote_path: str
    ) -> Iterator[UploadFileRequest]:
        yield UploadFileRequest(
            header=UploadFileHeader(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
                path=remote_path,
            )
        )
        while True:
            chunk = src.read(UPLOAD_CHUNK_BYTES)
            if not chunk:
                break
            yield UploadFileRequest(chunk=chunk)

    def _upload_bytes_in_parts(self, data: memoryview, remote_path: str) -> None:
        upload_id = secrets.token_hex(16)
        total = len(data)
        org_id = self._context.resolve_org_id()
        for offset in range(0, total, self._part_bytes):
            end = min(offset + self._part_bytes, total)
            finish = end == total
            part = data[offset:end]

            def part_requests(
                part_view: memoryview = part,
                part_offset: int = offset,
                is_finish: bool = finish,
            ) -> Iterator[UploadFilePartRequest]:
                yield UploadFilePartRequest(
                    header=UploadFilePartHeader(
                        org_id=org_id,
                        environment_id=self._environment_id,
                        path=remote_path,
                        upload_id=upload_id,
                        offset=part_offset,
                        finish=is_finish,
                    )
                )
                for cursor in range(0, len(part_view), UPLOAD_CHUNK_BYTES):
                    yield UploadFilePartRequest(
                        chunk=bytes(part_view[cursor : cursor + UPLOAD_CHUNK_BYTES])
                    )

            response = self._context.client_stream(
                self._client.upload_file_part, part_requests()
            )
            if response.size != end:
                raise RuntimeError(
                    f"upload part ended with {response.size} bytes held; expected {end}"
                )
            if finish and not response.finished:
                raise RuntimeError("server did not publish file after final upload part")

    def _upload_stream_in_parts(
        self, src: BinaryIO, remote_path: str, total: int | None
    ) -> None:
        upload_id = secrets.token_hex(16)
        org_id = self._context.resolve_org_id()
        offset = 0
        pending = src.read(UPLOAD_CHUNK_BYTES)
        while True:
            part_limit = self._part_bytes
            sent = 0

            # Stream chunks directly without buffering the entire part when size is known.
            if total is not None:
                part_len = min(self._part_bytes, total - offset)
                finish = offset + part_len >= total

                def known_part_requests(
                    expected_len: int = part_len,
                    part_offset: int = offset,
                    is_finish: bool = finish,
                ) -> Iterator[UploadFilePartRequest]:
                    nonlocal pending, sent
                    yield UploadFilePartRequest(
                        header=UploadFilePartHeader(
                            org_id=org_id,
                            environment_id=self._environment_id,
                            path=remote_path,
                            upload_id=upload_id,
                            offset=part_offset,
                            finish=is_finish,
                        )
                    )
                    remaining_in_part = expected_len
                    while remaining_in_part > 0:
                        if not pending:
                            pending = src.read(min(UPLOAD_CHUNK_BYTES, remaining_in_part))
                            if not pending:
                                break
                        take = min(len(pending), remaining_in_part)
                        chunk = pending if take == len(pending) else pending[:take]
                        pending = b"" if take == len(pending) else pending[take:]
                        sent += len(chunk)
                        remaining_in_part -= len(chunk)
                        yield UploadFilePartRequest(chunk=chunk)

                response = self._context.client_stream(
                    self._client.upload_file_part, known_part_requests()
                )
                expected_end = offset + sent
                if response.size != expected_end:
                    raise RuntimeError(
                        f"upload part ended with {response.size} bytes held; expected {expected_end}"
                    )
                offset = expected_end
                if finish:
                    if not response.finished:
                        raise RuntimeError("server did not publish file after final upload part")
                    return
                continue

            # Unknown-size stream: stream chunks up to part_bytes using 1-chunk lookahead.
            sent = 0
            finish_sent = False

            def unknown_part_requests() -> Iterator[UploadFilePartRequest]:
                nonlocal pending, sent, finish_sent
                first = pending
                next_chunk = src.read(UPLOAD_CHUNK_BYTES) if first else b""
                is_empty_finish = not first
                # If the stream fits within this part (no more data after first chunk), finish now;
                # otherwise stream chunks up to part_limit and finish on EOF.
                if is_empty_finish:
                    finish_sent = True
                    yield UploadFilePartRequest(
                        header=UploadFilePartHeader(
                            org_id=org_id,
                            environment_id=self._environment_id,
                            path=remote_path,
                            upload_id=upload_id,
                            offset=offset,
                            finish=True,
                        )
                    )
                    return
                # When stream size is unknown, send non-finishing parts until EOF, then a final empty finish=True part.
                pending = next_chunk
                yield UploadFilePartRequest(
                    header=UploadFilePartHeader(
                        org_id=org_id,
                        environment_id=self._environment_id,
                        path=remote_path,
                        upload_id=upload_id,
                        offset=offset,
                        finish=False,
                    )
                )
                yield UploadFilePartRequest(chunk=first)
                sent += len(first)
                while pending and sent < part_limit:
                    take = min(len(pending), part_limit - sent)
                    chunk = pending if take == len(pending) else pending[:take]
                    pending = (
                        src.read(UPLOAD_CHUNK_BYTES)
                        if take == len(pending)
                        else pending[take:]
                    )
                    sent += len(chunk)
                    yield UploadFilePartRequest(chunk=chunk)

            response = self._context.client_stream(
                self._client.upload_file_part, unknown_part_requests()
            )
            expected_end = offset + sent
            if response.size != expected_end:
                raise RuntimeError(
                    f"upload part ended with {response.size} bytes held; expected {expected_end}"
                )
            offset = expected_end
            if finish_sent:
                if not response.finished:
                    raise RuntimeError("server did not publish file after final upload part")
                return


def _remaining_stream_size(src: BinaryIO) -> int | None:
    try:
        if not src.seekable():
            return None
        pos = src.tell()
        end = src.seek(0, os.SEEK_END)
        src.seek(pos, os.SEEK_SET)
        return max(0, end - pos)
    except (AttributeError, OSError, ValueError):
        return None
