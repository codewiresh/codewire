#!/usr/bin/env python3
"""Download a Forgejo Actions workflow artifact with bounded retry and backoff.

Uses the Forgejo Actions v3 runtime artifact API (ACTIONS_RUNTIME_URL,
ACTIONS_RUNTIME_TOKEN, GITHUB_RUN_ID) and retries only transient transport,
EOF, truncation, timeout, 408, 429, and 5xx errors with exponential backoff
(default: 4 attempts with 2s/4s/8s delays). External-origin URLs under
/api/actions_pipeline/ returned by list-artifacts or list-items are rewritten
onto ACTIONS_RUNTIME_URL so traffic stays on the internal runtime origin and
Authorization is strictly limited to ACTIONS_RUNTIME_URL. Permanent errors
(4xx other than 408/429, missing artifact, path traversal, or checksum
mismatch) fail closed without retrying and leave no partial files behind.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from typing import Callable, TypeVar

API_VERSION = "6.0-preview"
PIPELINE_API_PREFIX = "/api/actions_pipeline/"
DEFAULT_ATTEMPTS = 4
DEFAULT_BASE_DELAY_SECONDS = 2.0
DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_RETRY_AFTER_SECONDS = 60.0
CHUNK_SIZE = 65536
RETRYABLE_HTTP_STATUSES = frozenset({408, 429})
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RUN_ID_RE = re.compile(r"^[0-9]+$")

T = TypeVar("T")
Origin = tuple[str, str, int]


class ArtifactDownloadError(RuntimeError):
    """Permanent (fail-closed) artifact download failure."""


class ChecksumMismatchError(ArtifactDownloadError):
    """Downloaded artifact failed SHA-256 verification."""


class TransientDownloadError(RuntimeError):
    """Transient transport, HTTP 5xx/408/429, or EOF/truncation error."""

    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


def _origin(url: str) -> Origin | None:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def _runtime_origin(runtime_url: str) -> Origin:
    origin = _origin(runtime_url)
    if origin is None:
        raise ArtifactDownloadError(f"invalid ACTIONS_RUNTIME_URL: {runtime_url!r}")
    return origin


def _rewrite_pipeline_url(raw_url: str, *, base_url: str) -> str:
    """Rewrite external-origin /api/actions_pipeline/ URLs onto ACTIONS_RUNTIME_URL.

    Forgejo emits fileContainerResourceUrl and contentLocation using its
    external ROOT_URL even when runners talk to it over an internal
    ACTIONS_RUNTIME_URL. Rewriting pipeline API paths onto ACTIONS_RUNTIME_URL
    keeps traffic on the internal runtime origin and ensures Authorization is
    never sent to any other origin. Non-pipeline URLs are returned unchanged
    without Authorization.
    """
    resolved = urllib.parse.urljoin(base_url, raw_url)
    parts = urllib.parse.urlsplit(resolved)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return resolved
    if parts.username is not None or parts.password is not None:
        return resolved
    if not parts.path.startswith(PIPELINE_API_PREFIX):
        return resolved
    if any(seg == ".." for seg in parts.path.split("/")):
        return resolved
    base_parts = urllib.parse.urlsplit(base_url)
    return urllib.parse.urlunsplit(
        (base_parts.scheme, base_parts.netloc, parts.path, parts.query, parts.fragment)
    )


class _SameOriginAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Authorization if a redirect leaves the runtime API origin."""

    def __init__(self, runtime_origin: Origin) -> None:
        super().__init__()
        self._runtime_origin = runtime_origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and _origin(new_req.full_url) != self._runtime_origin:
            new_req.remove_header("Authorization")
            new_req.unredirected_hdrs.pop("Authorization", None)
        return new_req


def _is_retryable_status(status: int) -> bool:
    return status in RETRYABLE_HTTP_STATUSES or 500 <= status <= 599


def _parse_retry_after(headers) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    try:
        value = float(raw.strip())
    except ValueError:
        return None
    if value < 0:
        return None
    return min(value, MAX_RETRY_AFTER_SECONDS)


def _format_delay(seconds: float) -> str:
    if seconds.is_integer():
        return str(int(seconds))
    return f"{seconds:.2f}".rstrip("0").rstrip(".")


def _with_retries(
    *,
    op: str,
    artifact_name: str,
    attempts: int,
    base_delay: float,
    fn: Callable[[int], T],
    sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    for attempt in range(1, attempts + 1):
        try:
            return fn(attempt)
        except ArtifactDownloadError:
            raise
        except TransientDownloadError as exc:
            reason = str(exc)
            retry_after = exc.retry_after
        except urllib.error.HTTPError as exc:
            status = exc.code
            headers = exc.headers
            exc.close()
            if not _is_retryable_status(status):
                raise ArtifactDownloadError(
                    f"{op} failed with non-retryable HTTP {status}"
                ) from exc
            reason = f"HTTP {status}"
            retry_after = _parse_retry_after(headers) if status == 429 else None
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            socket.timeout,
            ConnectionError,
            ssl.SSLError,
            EOFError,
            zlib.error,
        ) as exc:
            reason = f"{type(exc).__name__}: {exc}"
            retry_after = None

        if attempt >= attempts:
            print(
                f'[artifact-download] class=transient-exhausted op={op} name={artifact_name} '
                f'reason="{reason}" attempts={attempts}',
                file=sys.stderr,
            )
            raise ArtifactDownloadError(
                f"{op} exhausted {attempts} attempts for {artifact_name}: {reason}"
            )

        wait_seconds = (
            retry_after
            if retry_after is not None
            else base_delay * (2 ** (attempt - 1))
        )
        print(
            f'[artifact-download] transient failure op={op} name={artifact_name} '
            f'reason="{reason}"; retrying in {_format_delay(wait_seconds)}s '
            f"(attempt {attempt + 1}/{attempts})",
            file=sys.stderr,
        )
        if wait_seconds > 0:
            sleep_fn(wait_seconds)

    raise AssertionError("unreachable")


def _safe_relative_path(artifact_name: str, item_path: str) -> Path:
    normalized = item_path.lstrip("/")
    prefix = f"{artifact_name}/"
    if normalized.startswith(prefix):
        rel = normalized[len(prefix) :]
    elif normalized == artifact_name:
        rel = Path(artifact_name).name
    else:
        raise ArtifactDownloadError(
            f"artifact item path {item_path!r} does not belong to {artifact_name!r}"
        )

    if not rel or "\x00" in rel or "\\" in rel:
        raise ArtifactDownloadError(f"unsafe artifact item path {item_path!r}")

    parts = [part for part in rel.split("/") if part != ""]
    if not parts or any(part in (".", "..") for part in parts):
        raise ArtifactDownloadError(f"unsafe artifact item path {item_path!r}")
    return Path(*parts)


def _resolve_target_path(dest_dir: Path, rel_path: Path) -> Path:
    dest_real = dest_dir.resolve()
    target = dest_real / rel_path
    # Walk every existing ancestor below dest_real to refuse symlink traversal.
    cur = dest_real
    for part in rel_path.parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise ArtifactDownloadError(f"refusing symlink directory in destination: {cur}")
    if target.is_symlink():
        raise ArtifactDownloadError(f"refusing symlink target in destination: {target}")
    try:
        target.resolve().relative_to(dest_real)
    except ValueError as exc:
        raise ArtifactDownloadError(
            f"resolved target {target} escapes destination {dest_real}"
        ) from exc
    return target


def _append_query_param(url: str, key: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query_pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query_pairs.append((key, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query_pairs), parts.fragment)
    )


def _build_request(
    url: str,
    *,
    runtime_origin: Origin,
    token: str,
    accept: str | None = None,
    accept_encoding: str | None = None,
) -> urllib.request.Request:
    headers: dict[str, str] = {}
    if _origin(url) == runtime_origin:
        headers["Authorization"] = f"Bearer {token}"
    if accept is not None:
        headers["Accept"] = accept
    if accept_encoding is not None:
        headers["Accept-Encoding"] = accept_encoding
    return urllib.request.Request(url, headers=headers, method="GET")


def _fetch_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    runtime_origin: Origin,
    token: str,
    timeout: float,
) -> dict:
    req = _build_request(
        url,
        runtime_origin=runtime_origin,
        token=token,
        accept=f"application/json;api-version={API_VERSION}",
    )
    with opener.open(req, timeout=timeout) as resp:
        expected_len_raw = resp.headers.get("Content-Length")
        body = resp.read()
        if expected_len_raw is not None:
            try:
                expected_len = int(expected_len_raw.strip())
            except ValueError:
                expected_len = None
            if expected_len is not None and len(body) != expected_len:
                raise TransientDownloadError(
                    f"truncated JSON response: got {len(body)} of {expected_len} bytes"
                )
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactDownloadError(f"invalid JSON from artifact API: {exc}") from exc
    if not isinstance(payload, dict):
        raise ArtifactDownloadError("unexpected non-object JSON from artifact API")
    return payload


def _stream_file(
    opener: urllib.request.OpenerDirector,
    url: str,
    target: Path,
    *,
    runtime_origin: Origin,
    token: str,
    timeout: float,
    attempt: int,
    expected_sha256: str | None = None,
) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.parent / f".{target.name}.partial.{os.getpid()}.{attempt}"
    req = _build_request(
        url,
        runtime_origin=runtime_origin,
        token=token,
        accept_encoding="gzip",
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            expected_len_raw = resp.headers.get("Content-Length")
            expected_len: int | None = None
            if expected_len_raw is not None:
                try:
                    expected_len = int(expected_len_raw.strip())
                except ValueError:
                    expected_len = None

            encoding = (resp.headers.get("Content-Encoding") or "").lower()
            is_gzip = "gzip" in {part.strip() for part in encoding.split(",")}
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS) if is_gzip else None
            hasher = hashlib.sha256() if expected_sha256 is not None else None

            raw_bytes = 0
            with open(partial, "wb") as out:
                while True:
                    chunk = resp.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    raw_bytes += len(chunk)
                    data = decomp.decompress(chunk) if decomp is not None else chunk
                    if data:
                        out.write(data)
                        if hasher is not None:
                            hasher.update(data)
                if decomp is not None:
                    tail = decomp.flush()
                    if tail:
                        out.write(tail)
                        if hasher is not None:
                            hasher.update(tail)

            if expected_len is not None and raw_bytes != expected_len:
                raise TransientDownloadError(
                    f"truncated response body: got {raw_bytes} of {expected_len} bytes"
                )
            if decomp is not None and not decomp.eof:
                raise TransientDownloadError("truncated gzip response stream (missing EOF)")

            if hasher is not None and expected_sha256 is not None:
                actual = hasher.hexdigest()
                if actual != expected_sha256:
                    raise ChecksumMismatchError(
                        f"{target.name} SHA-256 mismatch (expected {expected_sha256}, got {actual})"
                    )

        os.replace(partial, target)
    except BaseException:
        try:
            partial.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def download_artifact(
    *,
    name: str,
    dest_dir: Path,
    runtime_url: str,
    runtime_token: str,
    run_id: str,
    attempts: int = DEFAULT_ATTEMPTS,
    base_delay: float = DEFAULT_BASE_DELAY_SECONDS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    expected_sha256: str | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> list[Path]:
    if not name or "/" in name or "\\" in name:
        raise ArtifactDownloadError(f"invalid artifact name: {name!r}")
    if not RUN_ID_RE.match(run_id):
        raise ArtifactDownloadError(f"invalid GITHUB_RUN_ID: {run_id!r}")
    if not runtime_token:
        raise ArtifactDownloadError("ACTIONS_RUNTIME_TOKEN is empty")
    runtime_origin = _runtime_origin(runtime_url)
    if expected_sha256 is not None and not SHA256_RE.match(expected_sha256):
        raise ArtifactDownloadError("--sha256 must be 64 lowercase hexadecimal digits")

    base_url = runtime_url if runtime_url.endswith("/") else runtime_url + "/"
    opener = urllib.request.build_opener(_SameOriginAuthRedirectHandler(runtime_origin))

    list_url = (
        f"{base_url}_apis/pipelines/workflows/{run_id}/artifacts"
        f"?api-version={API_VERSION}"
    )
    listing = _with_retries(
        op="list-artifacts",
        artifact_name=name,
        attempts=attempts,
        base_delay=base_delay,
        fn=lambda _attempt: _fetch_json(
            opener,
            list_url,
            runtime_origin=runtime_origin,
            token=runtime_token,
            timeout=timeout,
        ),
        sleep_fn=sleep_fn,
    )

    artifacts = listing.get("value")
    if not isinstance(artifacts, list):
        raise ArtifactDownloadError("artifact listing missing value list")

    matched = next(
        (entry for entry in artifacts if isinstance(entry, dict) and entry.get("name") == name),
        None,
    )
    if matched is None:
        raise ArtifactDownloadError(f"artifact not found in run {run_id}: {name}")

    container_raw = matched.get("fileContainerResourceUrl")
    if not isinstance(container_raw, str) or not container_raw:
        raise ArtifactDownloadError(f"artifact {name!r} missing fileContainerResourceUrl")

    container_url = _append_query_param(
        _rewrite_pipeline_url(container_raw, base_url=base_url),
        "itemPath",
        name,
    )
    container = _with_retries(
        op="list-items",
        artifact_name=name,
        attempts=attempts,
        base_delay=base_delay,
        fn=lambda _attempt: _fetch_json(
            opener,
            container_url,
            runtime_origin=runtime_origin,
            token=runtime_token,
            timeout=timeout,
        ),
        sleep_fn=sleep_fn,
    )

    raw_items = container.get("value")
    if not isinstance(raw_items, list):
        raise ArtifactDownloadError(f"artifact container for {name!r} missing value list")

    file_items = [
        item
        for item in raw_items
        if isinstance(item, dict) and item.get("itemType", "file") == "file"
    ]
    if not file_items:
        raise ArtifactDownloadError(f"artifact {name!r} contains no files")
    if expected_sha256 is not None and len(file_items) != 1:
        raise ArtifactDownloadError(
            f"--sha256 requires a single-file artifact; {name!r} has {len(file_items)} files"
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    downloaded: list[Path] = []
    for item in file_items:
        item_path = item.get("path")
        content_raw = item.get("contentLocation")
        if not isinstance(item_path, str) or not isinstance(content_raw, str) or not content_raw:
            raise ArtifactDownloadError(f"artifact {name!r} has malformed file entry")
        rel_path = _safe_relative_path(name, item_path)
        target = _resolve_target_path(dest_dir, rel_path)
        content_url = _rewrite_pipeline_url(content_raw, base_url=base_url)

        _with_retries(
            op="download-file",
            artifact_name=f"{name}/{rel_path.as_posix()}",
            attempts=attempts,
            base_delay=base_delay,
            fn=lambda attempt, u=content_url, t=target: _stream_file(
                opener,
                u,
                t,
                runtime_origin=runtime_origin,
                token=runtime_token,
                timeout=timeout,
                attempt=attempt,
                expected_sha256=expected_sha256,
            ),
            sleep_fn=sleep_fn,
        )
        downloaded.append(target)

    return downloaded


def _parse_args(argv: list[str]) -> argparse.Namespace:
    default_attempts = int(os.environ.get("ARTIFACT_DOWNLOAD_ATTEMPTS", str(DEFAULT_ATTEMPTS)))
    default_delay = float(
        os.environ.get("ARTIFACT_DOWNLOAD_BASE_DELAY_SECONDS", str(DEFAULT_BASE_DELAY_SECONDS))
    )
    default_timeout = float(
        os.environ.get("ARTIFACT_DOWNLOAD_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS))
    )

    parser = argparse.ArgumentParser(
        description="Download a Forgejo Actions workflow artifact with bounded retry/backoff."
    )
    parser.add_argument("--name", required=True, help="Workflow artifact name.")
    parser.add_argument("--path", required=True, help="Destination directory.")
    parser.add_argument("--attempts", type=int, default=default_attempts, help="Max attempts (1-20).")
    parser.add_argument(
        "--base-delay",
        type=float,
        default=default_delay,
        help="Initial backoff delay in seconds (0-60).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=default_timeout,
        help="Per-request socket timeout in seconds (1-600).",
    )
    parser.add_argument(
        "--sha256",
        default=None,
        help="Optional expected lowercase SHA-256 for a single-file artifact (fail-closed).",
    )
    args = parser.parse_args(argv)
    if not (1 <= args.attempts <= 20):
        parser.error("--attempts must be between 1 and 20")
    if not (0.0 <= args.base_delay <= 60.0):
        parser.error("--base-delay must be between 0 and 60")
    if not (1.0 <= args.timeout <= 600.0):
        parser.error("--timeout must be between 1 and 600")
    return args


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    runtime_url = os.environ.get("ACTIONS_RUNTIME_URL", "")
    runtime_token = os.environ.get("ACTIONS_RUNTIME_TOKEN", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    try:
        files = download_artifact(
            name=args.name,
            dest_dir=Path(args.path),
            runtime_url=runtime_url,
            runtime_token=runtime_token,
            run_id=run_id,
            attempts=args.attempts,
            base_delay=args.base_delay,
            timeout=args.timeout,
            expected_sha256=args.sha256,
        )
    except ArtifactDownloadError as exc:
        print(f"download-workflow-artifact: {exc}", file=sys.stderr)
        return 1
    print(f"[artifact-download] downloaded {len(files)} file(s) for {args.name} into {args.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
