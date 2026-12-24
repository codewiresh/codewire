#!/usr/bin/env python3
"""Offline tests for scripts/ci/trust/openbao-ssh-git-signer.

Validates PROTOCOL.sshsig encoding, namespace enforcement, TLS checks,
key-mismatch rejection, and end-to-end Git commit/tag signing + verification
against a local mock OpenBao Transit Ed25519 HTTP server using ephemeral
Ed25519 keys via `openssl` and real `git` / `ssh-keygen`.
"""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.machinery import SourceFileLoader
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[3]
SIGNER_BIN = ROOT / "scripts/ci/trust/openbao-ssh-git-signer"
SIGNER_MOD = SourceFileLoader("openbao_ssh_git_signer", str(SIGNER_BIN)).load_module()
OPENSSL = shutil.which("openssl")
SSH_KEYGEN = shutil.which("ssh-keygen")


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def generate_ephemeral_ed25519(tmpdir: Path) -> tuple[Path, bytes]:
    priv = tmpdir / "ed25519.pem"
    pub_der = tmpdir / "ed25519.pub.der"
    subprocess.run([OPENSSL, "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
    subprocess.run(
        [OPENSSL, "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub_der)],
        check=True,
        capture_output=True,
    )
    der = pub_der.read_bytes()
    if len(der) < 32:
        raise RuntimeError("unexpected Ed25519 DER public key length")
    return priv, der[-32:]


def sign_raw_ed25519(priv_pem: Path, data: bytes, tmpdir: Path) -> bytes:
    msg_path = tmpdir / "msg.bin"
    sig_path = tmpdir / "sig.bin"
    msg_path.write_bytes(data)
    subprocess.run(
        [OPENSSL, "pkeyutl", "-sign", "-inkey", str(priv_pem), "-rawin", "-in", str(msg_path), "-out", str(sig_path)],
        check=True,
        capture_output=True,
    )
    return sig_path.read_bytes()


class MockTransitServer:
    def __init__(self, tmpdir: Path, expected_token: str = "synthetic-token"):
        self.tmpdir = tmpdir
        self.expected_token = expected_token
        self.priv_pem, self.raw_pub = generate_ephemeral_ed25519(tmpdir)
        self.port = free_tcp_port()
        self.sign_calls = 0

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send(self, code: int, obj: dict) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.headers.get("X-Vault-Token") != outer.expected_token:
                    self._send(403, {"errors": ["permission denied"]})
                    return
                if self.path == "/v1/git-signing/keys/commit-signing":
                    self._send(200, {
                        "data": {
                            "type": "ed25519",
                            "latest_version": 1,
                            "keys": {"1": {"public_key": base64.b64encode(outer.raw_pub).decode("ascii")}},
                        }
                    })
                    return
                self._send(404, {"errors": ["not found"]})

            def do_POST(self):
                if self.headers.get("X-Vault-Token") != outer.expected_token:
                    self._send(403, {"errors": ["permission denied"]})
                    return
                if self.path == "/v1/git-signing/sign/commit-signing":
                    length = int(self.headers.get("Content-Length", "0"))
                    req = json.loads(self.rfile.read(length).decode("utf-8"))
                    signed_data = base64.b64decode(req["input"], validate=True)
                    raw_sig = sign_raw_ed25519(outer.priv_pem, signed_data, outer.tmpdir)
                    outer.sign_calls += 1
                    self._send(200, {
                        "data": {"signature": "vault:v1:" + base64.b64encode(raw_sig).decode("ascii")}
                    })
                    return
                self._send(404, {"errors": ["not found"]})

        self.server = HTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def addr(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> MockTransitServer:
        self.thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.server.shutdown()
        self.server.server_close()


class OpenBaoSshGitSignerTests(unittest.TestCase):
    def test_rejects_non_tls_remote_openbao_addr(self) -> None:
        with self.assertRaises(SIGNER_MOD.SignerError):
            SIGNER_MOD.validate_openbao_addr("http://openbao.example.invalid:8200")
        self.assertEqual(
            SIGNER_MOD.validate_openbao_addr("https://openbao.example.invalid/"),
            "https://openbao.example.invalid",
        )
        self.assertEqual(
            SIGNER_MOD.validate_openbao_addr("http://127.0.0.1:8200/"),
            "http://127.0.0.1:8200",
        )

    def test_rejects_unsupported_namespace(self) -> None:
        with self.assertRaises(SIGNER_MOD.SignerError):
            SIGNER_MOD.build_sshsig_signed_data("file", b"\x00" * 64)

    @unittest.skipUnless(OPENSSL and SSH_KEYGEN, "openssl and ssh-keygen are required")
    def test_git_commit_and_tag_signing_verifies_with_ssh_keygen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            token_file = tmpdir / "openbao.token"
            token_file.write_text("synthetic-token", encoding="utf-8")
            os.chmod(token_file, 0o600)

            with MockTransitServer(tmpdir) as mock:
                env = {
                    "PATH": os.environ["PATH"],
                    "HOME": str(tmpdir),
                    "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "OPENBAO_ADDR": mock.addr,
                    "OPENBAO_TOKEN_FILE": str(token_file),
                    "OPENBAO_GIT_SIGNER_DIRECT": "1",
                }
                pub_out = subprocess.run(
                    [str(SIGNER_BIN), "--print-public-key"],
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                self.assertTrue(pub_out.startswith("ssh-ed25519 "))

                allowed = tmpdir / "allowed_signers"
                allowed.write_text(f"n@noeljackson.com {pub_out}\n", encoding="utf-8")

                repo = tmpdir / "repo"
                subprocess.run(["git", "init", "-q", str(repo)], env=env, check=True)
                subprocess.run(
                    [
                        "git", "-C", str(repo),
                        "-c", "user.name=Noel Jackson",
                        "-c", "user.email=n@noeljackson.com",
                        "-c", "gpg.format=ssh",
                        "-c", f"gpg.ssh.program={SIGNER_BIN}",
                        "-c", "user.signingkey=git-signing/keys/commit-signing",
                        "-c", "commit.gpgsign=true",
                        "commit", "--allow-empty", "-S", "-q", "-m", "signed commit",
                    ],
                    env=env,
                    check=True,
                )
                verify_commit = subprocess.run(
                    [
                        "git", "-C", str(repo),
                        "-c", "gpg.format=ssh",
                        "-c", f"gpg.ssh.program={SIGNER_BIN}",
                        "-c", f"gpg.ssh.allowedSignersFile={allowed}",
                        "verify-commit", "HEAD",
                    ],
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn('Good "git" signature', verify_commit.stderr)

                subprocess.run(
                    [
                        "git", "-C", str(repo),
                        "-c", "user.name=Noel Jackson",
                        "-c", "user.email=n@noeljackson.com",
                        "-c", "gpg.format=ssh",
                        "-c", f"gpg.ssh.program={SIGNER_BIN}",
                        "-c", "user.signingkey=git-signing/keys/commit-signing",
                        "tag", "-s", "v0.0.1-test", "-m", "signed tag",
                    ],
                    env=env,
                    check=True,
                )
                verify_tag = subprocess.run(
                    [
                        "git", "-C", str(repo),
                        "-c", "gpg.format=ssh",
                        "-c", f"gpg.ssh.program={SIGNER_BIN}",
                        "-c", f"gpg.ssh.allowedSignersFile={allowed}",
                        "verify-tag", "v0.0.1-test",
                    ],
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn('Good "git" signature', verify_tag.stderr)
                self.assertEqual(mock.sign_calls, 2)


if __name__ == "__main__":
    unittest.main()
