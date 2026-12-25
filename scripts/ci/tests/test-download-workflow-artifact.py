#!/usr/bin/env python3
"""Unit tests for scripts/ci/release/download_workflow_artifact.py."""

from __future__ import annotations

import gzip
import hashlib
import http.server
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = ROOT / "scripts/ci/release/download_workflow_artifact.py"

SPEC = importlib.util.spec_from_file_location("download_workflow_artifact", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
DWA = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = DWA
SPEC.loader.exec_module(DWA)


class _MockArtifactServer:
    """Local HTTP server emulating Forgejo's Actions v3 artifact endpoints."""

    def __init__(self) -> None:
        self.artifacts: dict[str, dict[str, bytes]] = {}
        self.gzip_files: set[str] = set()
        self.expected_token = "test-runtime-token"
        self.run_id = "135406"
        self.download_plan: list[str] = []
        self.list_plan: list[str] = []
        self.items_plan: list[str] = []
        self.requests: list[tuple[str, str | None]] = []
        self.custom_container_urls: dict[str, str] = {}
        self.custom_content_locations: dict[str, str] = {}
        self.custom_item_paths: dict[str, list[dict[str, str]]] = {}

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def _check_auth(self) -> bool:
                auth = self.headers.get("Authorization")
                outer.requests.append((self.path, auth))
                if auth != f"Bearer {outer.expected_token}":
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return False
                return True

            def _send_json(self, status: int, payload: dict) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _apply_fault(self, action: str) -> bool:
                if action == "ok":
                    return False
                if action.startswith("http:"):
                    parts = action.split(":")
                    code = int(parts[1])
                    self.send_response(code)
                    if len(parts) >= 3:
                        self.send_header("Retry-After", parts[2])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return True
                if action == "eof_header":
                    # Drop the TCP connection before sending any status line.
                    self.connection.close()
                    return True
                return False

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/external/"):
                    outer.requests.append((self.path, self.headers.get("Authorization")))
                    body = b"external-payload"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if not self._check_auth():
                    return

                prefix = f"/api/actions_pipeline/_apis/pipelines/workflows/{outer.run_id}/artifacts"
                if self.path.startswith(prefix + "?"):
                    action = outer.list_plan.pop(0) if outer.list_plan else "ok"
                    if self._apply_fault(action):
                        return
                    items = [
                        {
                            "name": name,
                            "fileContainerResourceUrl": outer.custom_container_urls.get(
                                name, f"{prefix}/container-{idx}/download_url"
                            ),
                        }
                        for idx, name in enumerate(outer.artifacts.keys(), start=1)
                    ]
                    self._send_json(200, {"count": len(items), "value": items})
                    return

                if "/download_url" in self.path:
                    action = outer.items_plan.pop(0) if outer.items_plan else "ok"
                    if self._apply_fault(action):
                        return
                    from urllib.parse import parse_qs, urlsplit

                    qs = parse_qs(urlsplit(self.path).query)
                    name = qs.get("itemPath", [""])[0]
                    if name in outer.custom_item_paths:
                        self._send_json(200, {"value": outer.custom_item_paths[name]})
                        return
                    files = outer.artifacts.get(name)
                    if files is None:
                        self.send_response(404)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    value = []
                    for idx, rel in enumerate(files.keys(), start=1):
                        key = f"{name}/{rel}"
                        loc = outer.custom_content_locations.get(
                            key, f"{prefix}/{idx}/download?item={key}"
                        )
                        value.append(
                            {
                                "path": key,
                                "itemType": "file",
                                "contentLocation": loc,
                            }
                        )
                    self._send_json(200, {"value": value})
                    return

                if "/download" in self.path:
                    action = outer.download_plan.pop(0) if outer.download_plan else "ok"
                    if self._apply_fault(action):
                        return
                    from urllib.parse import parse_qs, urlsplit

                    qs = parse_qs(urlsplit(self.path).query)
                    key = qs.get("item", [""])[0]
                    name, _, rel = key.partition("/")
                    data = outer.artifacts.get(name, {}).get(rel)
                    if data is None:
                        self.send_response(404)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return

                    if action == "redirect_external":
                        self.send_response(302)
                        self.send_header("Location", outer.external_url)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return

                    is_gzip = key in outer.gzip_files
                    wire = gzip.compress(data) if is_gzip else data

                    if action == "truncated_cl":
                        self.send_response(200)
                        if is_gzip:
                            self.send_header("Content-Encoding", "gzip")
                        self.send_header("Content-Length", str(len(wire)))
                        self.end_headers()
                        self.wfile.write(wire[: max(1, len(wire) // 2)])
                        self.wfile.flush()
                        self.close_connection = True
                        return

                    if action == "truncated_gzip":
                        # Chunked/close-delimited response with truncated gzip stream.
                        self.send_response(200)
                        self.send_header("Content-Encoding", "gzip")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(wire[: max(1, len(wire) // 2)])
                        self.wfile.flush()
                        self.close_connection = True
                        return

                    self.send_response(200)
                    if is_gzip:
                        self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(wire)))
                    self.end_headers()
                    self.wfile.write(wire)
                    return

                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.external_url = ""

    @property
    def server_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    @property
    def runtime_url(self) -> str:
        return f"{self.server_url}/api/actions_pipeline/"

    def __enter__(self) -> _MockArtifactServer:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class DownloadWorkflowArtifactTests(unittest.TestCase):
    def test_retries_transient_5xx_and_eof_with_exponential_backoff(self) -> None:
        payload = b"signed-release-tarball-bytes" * 1024
        delays: list[float] = []
        with _MockArtifactServer() as srv, tempfile.TemporaryDirectory() as tmp:
            srv.artifacts["cw-release-delivery-135406"] = {"SHA256SUMS": payload}
            srv.download_plan = ["http:502", "eof_header", "truncated_cl", "ok"]
            dest = Path(tmp) / "out"
            files = DWA.download_artifact(
                name="cw-release-delivery-135406",
                dest_dir=dest,
                runtime_url=srv.runtime_url,
                runtime_token=srv.expected_token,
                run_id=srv.run_id,
                attempts=4,
                base_delay=2.0,
                sleep_fn=delays.append,
            )
            self.assertEqual(files, [dest.resolve() / "SHA256SUMS"])
            self.assertEqual((dest / "SHA256SUMS").read_bytes(), payload)
            self.assertEqual(delays, [2.0, 4.0, 8.0])
            # No leftover partial files.
            self.assertEqual([p.name for p in dest.iterdir()], ["SHA256SUMS"])

    def test_retries_429_respects_retry_after_and_408_uses_backoff(self) -> None:
        payload = b"ok-bytes"
        delays: list[float] = []
        with _MockArtifactServer() as srv, tempfile.TemporaryDirectory() as tmp:
            srv.artifacts["art"] = {"nested/file.bin": payload}
            srv.download_plan = ["http:429:5", "http:408", "ok"]
            dest = Path(tmp) / "out"
            DWA.download_artifact(
                name="art",
                dest_dir=dest,
                runtime_url=srv.runtime_url,
                runtime_token=srv.expected_token,
                run_id=srv.run_id,
                attempts=4,
                base_delay=2.0,
                sleep_fn=delays.append,
            )
            self.assertEqual((dest / "nested/file.bin").read_bytes(), payload)
            self.assertEqual(delays, [5.0, 4.0])

    def test_gzip_response_and_truncated_gzip_retry(self) -> None:
        payload = b"compressed-artifact-content\n" * 512
        delays: list[float] = []
        with _MockArtifactServer() as srv, tempfile.TemporaryDirectory() as tmp:
            srv.artifacts["gz-art"] = {"runtime.tar": payload}
            srv.gzip_files.add("gz-art/runtime.tar")
            srv.download_plan = ["truncated_gzip", "ok"]
            dest = Path(tmp) / "out"
            DWA.download_artifact(
                name="gz-art",
                dest_dir=dest,
                runtime_url=srv.runtime_url,
                runtime_token=srv.expected_token,
                run_id=srv.run_id,
                attempts=4,
                base_delay=2.0,
                sleep_fn=delays.append,
            )
            self.assertEqual((dest / "runtime.tar").read_bytes(), payload)
            self.assertEqual(delays, [2.0])

    def test_fails_closed_on_404_without_retry(self) -> None:
        delays: list[float] = []
        with _MockArtifactServer() as srv, tempfile.TemporaryDirectory() as tmp:
            srv.artifacts["art"] = {"file.bin": b"x"}
            srv.download_plan = ["http:404", "ok"]
            dest = Path(tmp) / "out"
            with self.assertRaises(DWA.ArtifactDownloadError):
                DWA.download_artifact(
                    name="art",
                    dest_dir=dest,
                    runtime_url=srv.runtime_url,
                    runtime_token=srv.expected_token,
                    run_id=srv.run_id,
                    attempts=4,
                    base_delay=2.0,
                    sleep_fn=delays.append,
                )
            self.assertEqual(delays, [])
            self.assertEqual(list(dest.iterdir()), [])

    def test_fails_closed_on_checksum_mismatch_without_retry(self) -> None:
        delays: list[float] = []
        with _MockArtifactServer() as srv, tempfile.TemporaryDirectory() as tmp:
            srv.artifacts["art"] = {"file.bin": b"tampered-bytes"}
            dest = Path(tmp) / "out"
            wrong_sha = hashlib.sha256(b"expected-bytes").hexdigest()
            with self.assertRaises(DWA.ChecksumMismatchError):
                DWA.download_artifact(
                    name="art",
                    dest_dir=dest,
                    runtime_url=srv.runtime_url,
                    runtime_token=srv.expected_token,
                    run_id=srv.run_id,
                    attempts=4,
                    base_delay=2.0,
                    expected_sha256=wrong_sha,
                    sleep_fn=delays.append,
                )
            self.assertEqual(delays, [])
            self.assertFalse((dest / "file.bin").exists())
            self.assertEqual(list(dest.iterdir()), [])

    def test_exhausted_transient_failures_fail_closed_and_leave_no_partial(self) -> None:
        delays: list[float] = []
        with _MockArtifactServer() as srv, tempfile.TemporaryDirectory() as tmp:
            srv.artifacts["art"] = {"file.bin": b"never-arrives"}
            srv.download_plan = ["http:503", "http:503", "http:503", "http:503"]
            dest = Path(tmp) / "out"
            with self.assertRaises(DWA.ArtifactDownloadError):
                DWA.download_artifact(
                    name="art",
                    dest_dir=dest,
                    runtime_url=srv.runtime_url,
                    runtime_token=srv.expected_token,
                    run_id=srv.run_id,
                    attempts=4,
                    base_delay=2.0,
                    sleep_fn=delays.append,
                )
            self.assertEqual(delays, [2.0, 4.0, 8.0])
            self.assertEqual(list(dest.iterdir()), [])

    def test_rejects_path_traversal(self) -> None:
        with _MockArtifactServer() as srv, tempfile.TemporaryDirectory() as tmp:
            srv.artifacts["art"] = {"ok.txt": b"x"}
            srv.custom_item_paths["art"] = [
                {
                    "path": "art/../../escape.txt",
                    "itemType": "file",
                    "contentLocation": "/api/actions_pipeline/x/download",
                }
            ]
            dest = Path(tmp) / "out"
            with self.assertRaises(DWA.ArtifactDownloadError):
                DWA.download_artifact(
                    name="art",
                    dest_dir=dest,
                    runtime_url=srv.runtime_url,
                    runtime_token=srv.expected_token,
                    run_id=srv.run_id,
                    attempts=2,
                    base_delay=0.0,
                )

    def test_strips_bearer_token_on_cross_origin_redirect(self) -> None:
        with _MockArtifactServer() as srv, _MockArtifactServer() as ext, tempfile.TemporaryDirectory() as tmp:
            ext_host, ext_port = ext.server.server_address
            srv.external_url = f"http://{ext_host}:{ext_port}/external/blob"
            srv.artifacts["art"] = {"blob.bin": b"ignored"}
            srv.download_plan = ["redirect_external"]
            dest = Path(tmp) / "out"
            DWA.download_artifact(
                name="art",
                dest_dir=dest,
                runtime_url=srv.runtime_url,
                runtime_token=srv.expected_token,
                run_id=srv.run_id,
                attempts=2,
                base_delay=0.0,
            )
            self.assertEqual((dest / "blob.bin").read_bytes(), b"external-payload")
            self.assertEqual(ext.requests, [("/external/blob", None)])

    def test_rewrites_external_pipeline_container_and_content_onto_runtime_url(self) -> None:
        payload = b"external-root-url-artifact-bytes"
        with (
            _MockArtifactServer() as internal,
            _MockArtifactServer() as external,
            tempfile.TemporaryDirectory() as tmp,
        ):
            prefix = f"/api/actions_pipeline/_apis/pipelines/workflows/{internal.run_id}/artifacts"
            internal.artifacts["art"] = {"bundle.tar": payload}
            internal.custom_container_urls["art"] = (
                f"{external.server_url}{prefix}/container-1/download_url"
            )
            internal.custom_content_locations["art/bundle.tar"] = (
                f"{external.server_url}{prefix}/1/download?item=art/bundle.tar"
            )
            dest = Path(tmp) / "out"
            files = DWA.download_artifact(
                name="art",
                dest_dir=dest,
                runtime_url=internal.runtime_url,
                runtime_token=internal.expected_token,
                run_id=internal.run_id,
                attempts=2,
                base_delay=0.0,
            )
            self.assertEqual(files, [dest.resolve() / "bundle.tar"])
            self.assertEqual((dest / "bundle.tar").read_bytes(), payload)
            # All pipeline traffic stayed on ACTIONS_RUNTIME_URL with Bearer auth;
            # the external host received zero requests and zero tokens.
            self.assertEqual(external.requests, [])
            self.assertEqual(len(internal.requests), 3)
            for _path, auth in internal.requests:
                self.assertEqual(auth, f"Bearer {internal.expected_token}")

    def test_arbitrary_external_content_location_does_not_rewrite_and_strips_auth(self) -> None:
        with (
            _MockArtifactServer() as internal,
            _MockArtifactServer() as third_party,
            tempfile.TemporaryDirectory() as tmp,
        ):
            internal.artifacts["art"] = {"blob.bin": b"unused"}
            internal.custom_content_locations["art/blob.bin"] = (
                f"{third_party.server_url}/external/blob"
            )

            dest = Path(tmp) / "out"
            DWA.download_artifact(
                name="art",
                dest_dir=dest,
                runtime_url=internal.runtime_url,
                runtime_token=internal.expected_token,
                run_id=internal.run_id,
                attempts=2,
                base_delay=0.0,
            )
            self.assertEqual((dest / "blob.bin").read_bytes(), b"external-payload")
            self.assertEqual(third_party.requests, [("/external/blob", None)])

    def test_non_pipeline_external_container_fails_closed_without_sending_auth(self) -> None:
        with (
            _MockArtifactServer() as internal,
            _MockArtifactServer() as rogue,
            tempfile.TemporaryDirectory() as tmp,
        ):
            internal.artifacts["art"] = {"file.bin": b"unused"}
            internal.custom_container_urls["art"] = (
                f"{rogue.server_url}/other/container-1/download_url"
            )
            rogue.artifacts["art"] = {"file.bin": b"secret"}

            dest = Path(tmp) / "out"
            with self.assertRaises(DWA.ArtifactDownloadError) as ctx:
                DWA.download_artifact(
                    name="art",
                    dest_dir=dest,
                    runtime_url=internal.runtime_url,
                    runtime_token=internal.expected_token,
                    run_id=internal.run_id,
                    attempts=2,
                    base_delay=0.0,
                )
            self.assertIn("401", str(ctx.exception))
            self.assertEqual(len(rogue.requests), 1)
            self.assertIsNone(rogue.requests[0][1])

    def test_pipeline_rewrite_and_strict_runtime_origin_auth_rules(self) -> None:
        base_url = "https://runtime.example:8443/api/actions_pipeline/"
        runtime_origin = DWA._runtime_origin(base_url)

        # External /api/actions_pipeline/ URLs rewrite onto ACTIONS_RUNTIME_URL.
        rewritten = DWA._rewrite_pipeline_url(
            "https://git.example.com/api/actions_pipeline/_apis/pipelines/workflows/1/artifacts/c/download_url?itemPath=a",
            base_url=base_url,
        )
        self.assertEqual(
            rewritten,
            "https://runtime.example:8443/api/actions_pipeline/_apis/pipelines/workflows/1/artifacts/c/download_url?itemPath=a",
        )
        req_rewritten = DWA._build_request(
            rewritten,
            runtime_origin=runtime_origin,
            token="tok",
        )
        self.assertEqual(req_rewritten.get_header("Authorization"), "Bearer tok")

        # Non-pipeline external URLs are not rewritten and never receive Authorization.
        external_url = DWA._rewrite_pipeline_url(
            "https://storage.example.com/buckets/art/blob.bin?sig=1",
            base_url=base_url,
        )
        self.assertEqual(external_url, "https://storage.example.com/buckets/art/blob.bin?sig=1")
        req_external = DWA._build_request(
            external_url,
            runtime_origin=runtime_origin,
            token="tok",
        )
        self.assertIsNone(req_external.get_header("Authorization"))

        # Path traversal under /api/actions_pipeline/ is not rewritten and gets no Authorization.
        traversal_url = DWA._rewrite_pipeline_url(
            "https://evil.example.com/api/actions_pipeline/../steal",
            base_url=base_url,
        )
        self.assertEqual(traversal_url, "https://evil.example.com/api/actions_pipeline/../steal")
        req_traversal = DWA._build_request(
            traversal_url,
            runtime_origin=runtime_origin,
            token="tok",
        )
        self.assertIsNone(req_traversal.get_header("Authorization"))

        # Scheme downgrade and embedded userinfo never receive Authorization.
        req_downgrade = DWA._build_request(
            "http://runtime.example:8443/api/actions_pipeline/items",
            runtime_origin=runtime_origin,
            token="tok",
        )
        self.assertIsNone(req_downgrade.get_header("Authorization"))

        userinfo_url = DWA._rewrite_pipeline_url(
            "https://user:pass@git.example.com/api/actions_pipeline/items",
            base_url=base_url,
        )
        self.assertEqual(userinfo_url, "https://user:pass@git.example.com/api/actions_pipeline/items")
        req_userinfo = DWA._build_request(
            userinfo_url,
            runtime_origin=runtime_origin,
            token="tok",
        )
        self.assertIsNone(req_userinfo.get_header("Authorization"))

    def test_cli_end_to_end_rewrites_external_pipeline_urls_even_when_server_url_is_internal(
        self,
    ) -> None:
        payload = b"cli-external-root-url-bytes"
        expected_sha = hashlib.sha256(payload).hexdigest()
        with (
            _MockArtifactServer() as internal,
            _MockArtifactServer() as external,
            tempfile.TemporaryDirectory() as tmp,
        ):
            prefix = f"/api/actions_pipeline/_apis/pipelines/workflows/{internal.run_id}/artifacts"
            internal.artifacts["cw-release-runtime-135406"] = {"runtime.tar": payload}
            internal.custom_container_urls["cw-release-runtime-135406"] = (
                f"{external.server_url}{prefix}/container-1/download_url"
            )
            internal.custom_content_locations["cw-release-runtime-135406/runtime.tar"] = (
                f"{external.server_url}{prefix}/1/download?item=cw-release-runtime-135406/runtime.tar"
            )
            dest = Path(tmp) / "runtime"
            env = {
                "PATH": os.environ.get("PATH", ""),
                "ACTIONS_RUNTIME_URL": internal.runtime_url,
                "ACTIONS_RUNTIME_TOKEN": internal.expected_token,
                "GITHUB_RUN_ID": internal.run_id,
                "GITHUB_SERVER_URL": internal.server_url,
                "ARTIFACT_DOWNLOAD_ATTEMPTS": "2",
                "ARTIFACT_DOWNLOAD_BASE_DELAY_SECONDS": "0",
            }
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(SCRIPT_PATH),
                    "--name",
                    "cw-release-runtime-135406",
                    "--path",
                    str(dest),
                    "--sha256",
                    expected_sha,
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual((dest / "runtime.tar").read_bytes(), payload)
            self.assertEqual(external.requests, [])
            self.assertNotIn(internal.expected_token, proc.stdout + proc.stderr)

    def test_cli_end_to_end_retries_and_succeeds(self) -> None:
        payload = b"cli-end-to-end-bytes"
        expected_sha = hashlib.sha256(payload).hexdigest()
        with _MockArtifactServer() as srv, tempfile.TemporaryDirectory() as tmp:
            srv.artifacts["cw-release-verifier-135406"] = {"verify-release-signatures": payload}
            srv.list_plan = ["http:502", "ok"]
            srv.items_plan = ["http:503", "ok"]
            srv.download_plan = ["truncated_cl", "ok"]
            dest = Path(tmp) / "verifier"
            env = {
                "PATH": os.environ.get("PATH", ""),
                "ACTIONS_RUNTIME_URL": srv.runtime_url,
                "ACTIONS_RUNTIME_TOKEN": srv.expected_token,
                "GITHUB_RUN_ID": srv.run_id,
                "ARTIFACT_DOWNLOAD_ATTEMPTS": "4",
                "ARTIFACT_DOWNLOAD_BASE_DELAY_SECONDS": "0",
            }
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(SCRIPT_PATH),
                    "--name",
                    "cw-release-verifier-135406",
                    "--path",
                    str(dest),
                    "--sha256",
                    expected_sha,
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual((dest / "verify-release-signatures").read_bytes(), payload)
            self.assertNotIn(srv.expected_token, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
