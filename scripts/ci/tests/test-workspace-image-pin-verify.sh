#!/usr/bin/env bash
# workspace-image-pin.py verify-signature passes only when the digest carries a
# valid main-CI-verified support signature naming an ancestor commit of the
# target commit (and matching expected source/inputs when requested), and fails
# closed on unsigned images, foreign/side-branch signatures, mismatches, bad
# keys, or a hanging verifier.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT

fail() {
  printf '[test-workspace-image-pin-verify] ERROR: %s\n' "$*" >&2
  exit 1
}

work="$(mktemp -d "${TMPDIR:-/tmp}/workspace-image-pin-verify.XXXXXX")"
trap 'rm -rf "$work"' EXIT
DIGEST="sha256:$(printf 'a%.0s' {1..64})"

repo="$work/repo"
git init -q -b main "$repo"
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
mkdir -p "$repo/scripts/ci/images" "$repo/scripts/ci/trust" "$repo/images/base" "$repo/images/workspace"
install -m 755 "$ROOT/scripts/ci/images/workspace-image-pin.py" "$repo/scripts/ci/images/"
printf 'FROM debian:12\n' >"$repo/images/base/Dockerfile"
printf 'FROM base\n' >"$repo/images/workspace/Dockerfile"
printf 'synthetic support public key\n' >"$repo/scripts/ci/trust/codewire-support-signing.pub"
cat >"$repo/scripts/ci/images/verify-support-image-signatures.sh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == --workspace && $# -eq 3 ]] || exit 64
printf '%s %s\n' "$2" "$3" >>"${FAKE_VERIFY_CALLS:?}"
[[ -z "${FAKE_VERIFY_HANG:-}" ]] || exec sleep 30
[[ -n "${FAKE_SIGNED_SOURCES:-}" ]] || { echo 'no valid support signature' >&2; exit 1; }
printf 'not-a-sha\n'
printf '%s\n' $FAKE_SIGNED_SOURCES
MOCK
chmod 0755 "$repo/scripts/ci/images/verify-support-image-signatures.sh"
git -C "$repo" add -A
git -C "$repo" commit -qm 'initial workspace image definition'
base_commit="$(git -C "$repo" rev-parse HEAD)"

git -C "$repo" switch -q -c side "$base_commit"
printf 'side\n' >"$repo/side.txt"
git -C "$repo" add side.txt
git -C "$repo" commit -qm 'side commit not in main'
side_commit="$(git -C "$repo" rev-parse HEAD)"

git -C "$repo" switch -q main
printf 'unrelated\n' >"$repo/unrelated.txt"
git -C "$repo" add unrelated.txt
git -C "$repo" commit -qm 'unrelated main commit'
main_same_inputs="$(git -C "$repo" rev-parse HEAD)"

printf 'RUN echo changed\n' >>"$repo/images/workspace/Dockerfile"
git -C "$repo" commit -qam 'workspace definition changed'
main_changed_inputs="$(git -C "$repo" rev-parse HEAD)"

foreign="$(printf '7%.0s' {1..40})"
pub="$repo/scripts/ci/trust/codewire-support-signing.pub"
export CODEWIRE_IMAGE_REGISTRY=registry.example.invalid
export FAKE_VERIFY_CALLS="$work/verify.calls"

verify() {
  : >"$FAKE_VERIFY_CALLS"
  python3 "$repo/scripts/ci/images/workspace-image-pin.py" --root "$repo" verify-signature "$@"
}
refuse() {
  local name="$1" expected="$2"
  shift 2
  set +e
  verify "$@" >"$work/$name.out" 2>"$work/$name.err"
  local rc=$?
  set -e
  [[ "$rc" -ne 0 ]] || fail "$name unexpectedly passed"
  grep -Fq -- "$expected" "$work/$name.err" || fail "$name missing reason $expected: $(cat "$work/$name.err")"
}

# 1. Harbor positive case: accepts ancestor commit among foreign/side candidates.
export FAKE_SIGNED_SOURCES="$foreign $side_commit $base_commit"
verify --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub" \
  --expected-source-sha "$base_commit" --match-inputs-of "$main_same_inputs" \
  >"$work/pass-harbor.out" 2>"$work/pass-harbor.err" ||
  fail "Harbor verify-signature failed: $(cat "$work/pass-harbor.err")"
grep -Fq "carries a main-CI-verified support signature from $base_commit" "$work/pass-harbor.out" ||
  fail "missing accepted source in stdout: $(cat "$work/pass-harbor.out")"
[[ "$(cat "$FAKE_VERIFY_CALLS")" == "registry.example.invalid/codewire/workspace@$DIGEST $pub" ]] ||
  fail "unexpected verifier call: $(cat "$FAKE_VERIFY_CALLS")"

# 2. Public GHCR positive case.
verify --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub" --public \
  >"$work/pass-ghcr.out" 2>"$work/pass-ghcr.err" ||
  fail "GHCR verify-signature failed: $(cat "$work/pass-ghcr.err")"
[[ "$(cat "$FAKE_VERIFY_CALLS")" == "ghcr.io/codewiresh/workspace@$DIGEST $pub" ]] ||
  fail "unexpected GHCR verifier call: $(cat "$FAKE_VERIFY_CALLS")"

# 3. Negative cases.
FAKE_SIGNED_SOURCES='' refuse unsigned 'no valid main-CI-verified support signature' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub"

FAKE_SIGNED_SOURCES="$foreign $side_commit" refuse non-ancestor 'names a source that' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub"

FAKE_SIGNED_SOURCES="$base_commit" refuse wrong-expected-source 'names expected source' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub" \
  --expected-source-sha "$main_same_inputs"

FAKE_SIGNED_SOURCES="$base_commit" refuse inputs-mismatch 'matching workspace inputs' \
  --commit "$main_changed_inputs" --digest "$DIGEST" --public-key "$pub" \
  --match-inputs-of "$main_changed_inputs"

ln -s "$pub" "$work/key.link"
refuse symlink-key 'symbolic link' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$work/key.link"

refuse bad-digest 'not a sha256 digest' \
  --commit "$main_same_inputs" --digest 'sha256:short' --public-key "$pub"

CODEWIRE_SUPPORT_SIGNATURE_VERIFY_TIMEOUT=1 FAKE_VERIFY_HANG=1 \
  refuse hanging-verifier 'timed out' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub"

# 4. Offline Sigstore v0.3 bundle verification and anonymous OCI fetch-bundle
# (including GHCR's referrers 404 -> sha256-<hex> fallback tag and multi-referrer
# selection across OS-scan and main-CI bundles).
python3 -I - "$repo/scripts/ci/images/workspace-image-pin.py" "$work/bundle-tests" "$base_commit" "$main_same_inputs" <<'PY' ||
import base64
import hashlib
import http.server
import importlib.util
import json
from pathlib import Path
import socketserver
import subprocess
import sys
import threading

tool_path, work_dir, src_sha, other_sha = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
work_dir.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location("ws_pin_bundle_test", tool_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

DIGEST = "sha256:" + "d" * 64
HEX = DIGEST.removeprefix("sha256:")


def make_keypair(name: str) -> tuple[Path, Path]:
    priv, pub = work_dir / f"{name}.key", work_dir / f"{name}.pub"
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
                   check=True, capture_output=True)
    return priv, pub


def make_bundle(priv: Path, pub: Path, digest: str, source_sha: str, annotations: dict[str, str]) -> bytes:
    stmt = {
        "_type": mod.INTOTO_STATEMENT_TYPE,
        "subject": [{"digest": {"sha256": digest.removeprefix("sha256:")}, "annotations": annotations}],
        "predicateType": mod.COSIGN_SIGN_PREDICATE_TYPE,
        "predicate": {},
    }
    payload = json.dumps(stmt, separators=(",", ":")).encode("utf-8")
    pae = mod.dsse_pae(mod.DSSE_PAYLOAD_TYPE, payload)
    pae_f, sig_f = work_dir / "pae.bin", work_dir / "sig.der"
    pae_f.write_bytes(pae)
    subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(priv), "-out", str(sig_f), str(pae_f)],
                   check=True, capture_output=True)
    bundle = {
        "mediaType": mod.SIGSTORE_BUNDLE_MEDIA_TYPE,
        "verificationMaterial": {"publicKey": {"hint": mod.public_key_hint(pub)}},
        "dsseEnvelope": {
            "payload": base64.b64encode(payload).decode("ascii"),
            "payloadType": mod.DSSE_PAYLOAD_TYPE,
            "signatures": [{"sig": base64.b64encode(sig_f.read_bytes()).decode("ascii")}],
        },
    }
    return json.dumps(bundle, separators=(",", ":")).encode("utf-8")


priv, pub = make_keypair("support")
bad_priv, bad_pub = make_keypair("other")

os_scan_blob = make_bundle(priv, pub, DIGEST, src_sha, {
    "dev.codewire.image-family": "workspace",
    "dev.codewire.source-sha": src_sha,
    "dev.codewire.os-scan": "pass",
})
main_ci_blob = make_bundle(priv, pub, DIGEST, src_sha, {
    "dev.codewire.image-family": "workspace",
    "dev.codewire.source-sha": src_sha,
    "dev.codewire.verified": "main-ci",
})


def make_referrer(blob: bytes) -> tuple[str, bytes, str, bytes]:
    ldig = "sha256:" + hashlib.sha256(blob).hexdigest()
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": mod.OCI_MANIFEST_MEDIA_TYPE,
        "artifactType": mod.SIGSTORE_BUNDLE_MEDIA_TYPE,
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "size": 2, "digest": "sha256:" + "0" * 64},
        "layers": [{"mediaType": mod.SIGSTORE_BUNDLE_MEDIA_TYPE, "size": len(blob), "digest": ldig}],
    }).encode("utf-8")
    mdig = "sha256:" + hashlib.sha256(manifest).hexdigest()
    return mdig, manifest, ldig, blob


m1, m1_b, l1, b1 = make_referrer(os_scan_blob)
m2, m2_b, l2, b2 = make_referrer(main_ci_blob)
index_body = json.dumps({
    "schemaVersion": 2,
    "mediaType": mod.OCI_INDEX_MEDIA_TYPE,
    "manifests": [
        {"mediaType": mod.OCI_MANIFEST_MEDIA_TYPE, "size": len(m1_b), "digest": m1, "artifactType": mod.SIGSTORE_BUNDLE_MEDIA_TYPE},
        {"mediaType": mod.OCI_MANIFEST_MEDIA_TYPE, "size": len(m2_b), "digest": m2, "artifactType": mod.SIGSTORE_BUNDLE_MEDIA_TYPE},
    ],
}).encode("utf-8")

routes = {
    f"/v2/codewiresh/workspace/manifests/sha256-{HEX}": index_body,
    f"/v2/codewiresh/workspace/manifests/{m1}": m1_b,
    f"/v2/codewiresh/workspace/manifests/{m2}": m2_b,
    f"/v2/codewiresh/workspace/blobs/{l1}": b1,
    f"/v2/codewiresh/workspace/blobs/{l2}": b2,
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        body = routes.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


class Server(socketserver.TCPServer):
    allow_reuse_address = True


srv = Server(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    out_bundle = work_dir / "fetched.sigstore.json"
    res = subprocess.run(
        [sys.executable, str(tool_path), "fetch-bundle",
         "--digest", DIGEST, "--source-sha", src_sha,
         "--public-key", str(pub), "--output", str(out_bundle),
         "--registry-url", f"http://127.0.0.1:{port}"],
        capture_output=True, text=True,
    )
    assert res.returncode == 0, f"fetch-bundle failed: {res.stdout}{res.stderr}"
    res2 = subprocess.run(
        [sys.executable, str(tool_path), "verify-bundle",
         "--bundle", str(out_bundle), "--public-key", str(pub),
         "--digest", DIGEST, "--source-sha", src_sha],
        capture_output=True, text=True,
    )
    assert res2.returncode == 0, f"verify-bundle failed: {res2.stdout}{res2.stderr}"

    # Wrong key refuses fetch-bundle and verify-bundle.
    res_bad_key = subprocess.run(
        [sys.executable, str(tool_path), "verify-bundle",
         "--bundle", str(out_bundle), "--public-key", str(bad_pub),
         "--digest", DIGEST, "--source-sha", src_sha],
        capture_output=True, text=True,
    )
    assert res_bad_key.returncode != 0, "verify-bundle accepted wrong key"

    # Wrong source-sha refuses fetch-bundle.
    res_bad_src = subprocess.run(
        [sys.executable, str(tool_path), "fetch-bundle",
         "--digest", DIGEST, "--source-sha", other_sha,
         "--public-key", str(pub), "--output", str(work_dir / "bad.json"),
         "--registry-url", f"http://127.0.0.1:{port}"],
        capture_output=True, text=True,
    )
    assert res_bad_src.returncode != 0, "fetch-bundle accepted mismatched source-sha"

    # Tampered blob digest refuses fetch-bundle.
    routes[f"/v2/codewiresh/workspace/blobs/{l2}"] = b2 + b" "
    res_tampered_blob = subprocess.run(
        [sys.executable, str(tool_path), "fetch-bundle",
         "--digest", DIGEST, "--source-sha", src_sha,
         "--public-key", str(pub), "--output", str(work_dir / "tampered.json"),
         "--registry-url", f"http://127.0.0.1:{port}"],
        capture_output=True, text=True,
    )
    assert res_tampered_blob.returncode != 0 and "digest check" in res_tampered_blob.stderr, (
        f"tampered blob was not rejected: {res_tampered_blob.stderr}"
    )
finally:
    srv.shutdown()
    srv.server_close()

# 5. Full verify-offline protected-base contract: exercises every positive and
# negative case against workspace-image-pin.py verify-offline (ready for
# source-approval.yml Slice 3b once Slice 3a lands on protected main).
import shutil

OLD_DIGEST = "sha256:" + "a" * 64
NEW_DIGEST = "sha256:" + "b" * 64
OTHER_DIGEST = "sha256:" + "c" * 64


def git_run(repo_dir: Path, *args: str) -> str:
    res = subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True, text=True, check=True)
    return res.stdout.strip()


def commit_all(repo_dir: Path, message: str) -> str:
    git_run(repo_dir, "add", "-A")
    git_run(repo_dir, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-q", "-m", message)
    return git_run(repo_dir, "rev-parse", "HEAD")


def render_pin(repo_dir: Path, digest: str, source_sha: str, previous: list[str],
               *, platforms=None, inputs_override=None, agents_override=None) -> str:
    pin = mod.validate({
        "digest": digest,
        "platforms": list(mod.RELEASE_PLATFORMS if platforms is None else platforms),
        "source_sha": source_sha,
        "inputs_sha256": inputs_override or mod.inputs_sha256(repo_dir, source_sha),
        "agents": dict(sorted((agents_override or mod.agent_versions(repo_dir, source_sha)).items())),
        "previous_digests": previous,
    })
    return mod.render(pin)


def sign_bundle_opts(
    signer_priv: Path,
    signer_pub: Path,
    digest: str,
    source_sha: str,
    *,
    family: str = "workspace",
    verified: str = "main-ci",
    hint_pub: Path | None = None,
    tamper_sig: bool = False,
) -> bytes:
    stmt = {
        "_type": mod.INTOTO_STATEMENT_TYPE,
        "subject": [{
            "digest": {"sha256": digest.removeprefix("sha256:")},
            "annotations": {
                "dev.codewire.image-family": family,
                "dev.codewire.source-sha": source_sha,
                "dev.codewire.verified": verified,
            },
        }],
        "predicateType": mod.COSIGN_SIGN_PREDICATE_TYPE,
        "predicate": {},
    }
    payload = json.dumps(stmt, separators=(",", ":")).encode("utf-8")
    pae = mod.dsse_pae(mod.DSSE_PAYLOAD_TYPE, payload)
    pae_f, sig_f = work_dir / "offline-pae.bin", work_dir / "offline-sig.der"
    pae_f.write_bytes(pae)
    subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(signer_priv), "-out", str(sig_f), str(pae_f)],
                   check=True, capture_output=True)
    sig_bytes = bytearray(sig_f.read_bytes())
    if tamper_sig:
        sig_bytes[-1] ^= 0x01
    bundle = {
        "mediaType": mod.SIGSTORE_BUNDLE_MEDIA_TYPE,
        "verificationMaterial": {"publicKey": {"hint": mod.public_key_hint(hint_pub or signer_pub)}},
        "dsseEnvelope": {
            "payload": base64.b64encode(payload).decode("ascii"),
            "payloadType": mod.DSSE_PAYLOAD_TYPE,
            "signatures": [{"sig": base64.b64encode(bytes(sig_bytes)).decode("ascii")}],
        },
    }
    return (json.dumps(bundle, indent=2, sort_keys=True) + "\n").encode("utf-8")


history = work_dir / "offline-history"
history.mkdir(parents=True, exist_ok=True)
git_run(history, "init", "-q", "-b", "main")
(history / "images/base").mkdir(parents=True)
(history / "images/workspace").mkdir(parents=True)
(history / "images/base/apt").write_text("base-v1\n", encoding="utf-8")
(history / "images/workspace/Dockerfile").write_text(
    "".join(f"RUN npm install -g {pkg}@1.0.0\n" for pkg in mod.AGENT_PACKAGES.values()),
    encoding="utf-8",
)
c1 = commit_all(history, "initial workspace definition")
(history / "images/workspace/Dockerfile").write_text(
    "".join(f"RUN npm install -g {pkg}@2.0.0\n" for pkg in mod.AGENT_PACKAGES.values()),
    encoding="utf-8",
)
base_sha = commit_all(history, "update workspace agents")
git_run(history, "checkout", "-q", "-b", "side", c1)
(history / "images/workspace/Dockerfile").write_text(
    "".join(f"RUN npm install -g {pkg}@3.0.0\n" for pkg in mod.AGENT_PACKAGES.values()),
    encoding="utf-8",
)
side_sha = commit_all(history, "unrelated branch workspace change")
git_run(history, "checkout", "-q", "main")

base_pin_text = render_pin(history, OLD_DIGEST, c1, [])
base_bundle_bytes = sign_bundle_opts(priv, pub, OLD_DIGEST, c1)
valid_cand_text = render_pin(history, NEW_DIGEST, base_sha, [OLD_DIGEST])
valid_cand_bundle = sign_bundle_opts(priv, pub, NEW_DIGEST, base_sha)


def run_offline(
    name: str,
    cand_text: str | None,
    cand_bundle: bytes | None,
    *,
    base_text: str | None = None,
    base_bundle: bytes | None = None,
    cand_pub: Path | None = None,
    symlink_cand_pin: bool = False,
    symlink_cand_bundle: bool = False,
    pass_history: bool = True,
    history_dir: Path | None = None,
    base_sha_arg: str | None = None,
    head_sha_arg: str | None = None,
) -> subprocess.CompletedProcess[str]:
    ws = work_dir / f"offline-{name}"
    if ws.exists():
        shutil.rmtree(ws)
    (ws / "base/crates/codewire-workspace-image/src").mkdir(parents=True)
    (ws / "base/scripts/ci/trust").mkdir(parents=True)
    (ws / "cand/crates/codewire-workspace-image/src").mkdir(parents=True)
    (ws / "cand/scripts/ci/trust").mkdir(parents=True)
    (ws / "base" / mod.PIN).write_text(base_pin_text if base_text is None else base_text, encoding="utf-8")
    if base_bundle is not None:
        (ws / "base" / mod.PIN_BUNDLE).write_bytes(base_bundle)
    shutil.copy2(pub, ws / "base" / mod.SUPPORT_PUBLIC_KEY)
    shutil.copy2(cand_pub or pub, ws / "cand" / mod.SUPPORT_PUBLIC_KEY)
    if symlink_cand_pin:
        (ws / "alt-pin.rs").write_text(cand_text or valid_cand_text, encoding="utf-8")
        (ws / "cand" / mod.PIN).symlink_to(ws / "alt-pin.rs")
    elif cand_text is not None:
        (ws / "cand" / mod.PIN).write_text(cand_text, encoding="utf-8")
    if symlink_cand_bundle:
        (ws / "alt-bundle.json").write_bytes(cand_bundle or valid_cand_bundle)
        (ws / "cand" / mod.PIN_BUNDLE).symlink_to(ws / "alt-bundle.json")
    elif cand_bundle is not None:
        (ws / "cand" / mod.PIN_BUNDLE).write_bytes(cand_bundle)
    cmd = [
        sys.executable, "-I", "-B", str(tool_path), "verify-offline",
        "--base", str(ws / "base"),
        "--candidate", str(ws / "cand"),
        "--public-key", str(ws / "base" / mod.SUPPORT_PUBLIC_KEY),
    ]
    if pass_history:
        cmd.extend(["--history", str(history_dir or history), "--base-sha", base_sha_arg or base_sha])
        if head_sha_arg is not None:
            cmd.extend(["--head-sha", head_sha_arg])
    return subprocess.run(cmd, capture_output=True, text=True)


# Unchanged pin & bundle (absent in both, or identical in both) skips cleanly.
r = run_offline("unchanged-no-bundle", base_pin_text, None, pass_history=False)
assert r.returncode == 0 and "unchanged from base" in r.stdout, f"{r.stdout}{r.stderr}"
r = run_offline("unchanged-with-bundle", base_pin_text, base_bundle_bytes, base_bundle=base_bundle_bytes, pass_history=False)
assert r.returncode == 0 and "unchanged from base" in r.stdout, f"{r.stdout}{r.stderr}"

# Valid rotation with valid signed bundle passes.
r = run_offline("valid-rotation", valid_cand_text, valid_cand_bundle)
assert r.returncode == 0 and f"proved {NEW_DIGEST} from {base_sha[:12]} (offline Cosign bundle verified)" in r.stdout, f"{r.stdout}{r.stderr}"

# Negative cases fail closed.
r = run_offline("unsigned", valid_cand_text, None)
assert r.returncode != 0 and "pin.sigstore.json is missing" in r.stderr, r.stderr

wrong_key_bundle = sign_bundle_opts(bad_priv, bad_pub, NEW_DIGEST, base_sha)
r = run_offline("wrong-key-hint", valid_cand_text, wrong_key_bundle)
assert r.returncode != 0 and "hint does not match" in r.stderr, r.stderr

spoofed_hint = sign_bundle_opts(bad_priv, bad_pub, NEW_DIGEST, base_sha, hint_pub=pub)
r = run_offline("wrong-key-sig", valid_cand_text, spoofed_hint)
assert r.returncode != 0 and "cryptographic signature failed" in r.stderr, r.stderr

tampered = sign_bundle_opts(priv, pub, NEW_DIGEST, base_sha, tamper_sig=True)
r = run_offline("tampered-sig", valid_cand_text, tampered)
assert r.returncode != 0 and "cryptographic signature failed" in r.stderr, r.stderr

r = run_offline("wrong-digest", valid_cand_text, base_bundle_bytes)
assert r.returncode != 0 and "subject digest does not match" in r.stderr, r.stderr

r = run_offline("wrong-family", valid_cand_text, sign_bundle_opts(priv, pub, NEW_DIGEST, base_sha, family="base"))
assert r.returncode != 0 and "image-family" in r.stderr, r.stderr

r = run_offline("wrong-verified", valid_cand_text, sign_bundle_opts(priv, pub, NEW_DIGEST, base_sha, verified="local-dev"))
assert r.returncode != 0 and "not main-CI verified" in r.stderr, r.stderr

r = run_offline("wrong-source", valid_cand_text, sign_bundle_opts(priv, pub, NEW_DIGEST, c1))
assert r.returncode != 0 and "source-sha" in r.stderr, r.stderr

r = run_offline("swapped-pubkey", valid_cand_text, wrong_key_bundle, cand_pub=bad_pub)
assert r.returncode != 0 and "may not also change scripts/ci/trust/codewire-support-signing.pub" in r.stderr, r.stderr

r = run_offline("deleted-bundle", base_pin_text, None, base_bundle=base_bundle_bytes)
assert r.returncode != 0 and "pin.sigstore.json is missing" in r.stderr, r.stderr

r = run_offline("single-platform", render_pin(history, NEW_DIGEST, base_sha, [OLD_DIGEST], platforms=["linux/amd64"]), valid_cand_bundle)
assert r.returncode != 0 and "does not serve linux/arm64" in r.stderr, r.stderr

r = run_offline("bad-rotation", render_pin(history, NEW_DIGEST, base_sha, [OTHER_DIGEST]), valid_cand_bundle)
assert r.returncode != 0 and "previous digest did not rotate cleanly from base" in r.stderr, r.stderr

side_bundle = sign_bundle_opts(priv, pub, NEW_DIGEST, side_sha)
r = run_offline("non-ancestor", render_pin(history, NEW_DIGEST, side_sha, [OLD_DIGEST]), side_bundle)
assert r.returncode != 0 and "not an ancestor of protected base" in r.stderr, r.stderr

r = run_offline("inputs-mismatch", render_pin(history, NEW_DIGEST, base_sha, [OLD_DIGEST], inputs_override="0" * 64), valid_cand_bundle)
assert r.returncode != 0 and "INPUTS_SHA256 mismatch" in r.stderr, r.stderr

bad_agents = dict(mod.agent_versions(history, base_sha))
bad_agents["codex"] = "9.9.9"
r = run_offline("agents-mismatch", render_pin(history, NEW_DIGEST, base_sha, [OLD_DIGEST], agents_override=bad_agents), valid_cand_bundle)
assert r.returncode != 0 and "AGENT_VERSIONS mismatch" in r.stderr, r.stderr

r = run_offline("symlink-cand-pin", valid_cand_text, valid_cand_bundle, symlink_cand_pin=True)
assert r.returncode != 0 and "missing or a symlink" in r.stderr, r.stderr

r = run_offline("symlink-cand-bundle", valid_cand_text, valid_cand_bundle, symlink_cand_bundle=True)
assert r.returncode != 0 and "missing or a symlink" in r.stderr, r.stderr

r = run_offline("missing-history", valid_cand_text, valid_cand_bundle, pass_history=False)
assert r.returncode != 0 and "protected base git history and BASE_SHA are required" in r.stderr, r.stderr

# 6. Stale-base PR after pin-bot rotation on main:
#    - Unrelated PR branched before pin-bot rotated main PASSES because its pin
#      and bundle are byte-identical to its unique merge-base on main.
#    - Any PR that modifies pin.rs or pin.sigstore.json (tampered, deleted, or
#      rotated against stale base instead of moved main) FAILS closed.
#    - Valid pin rotation from moved main + Cosign bundle PASSES.
#    - Release/main `check --release` behaviour is unchanged.
stale_hist = work_dir / "stale-base-history"
shutil.copytree(history, stale_hist)
(stale_hist / "crates/codewire-workspace-image/src").mkdir(parents=True, exist_ok=True)
(stale_hist / mod.PIN).write_text(base_pin_text, encoding="utf-8")
(stale_hist / mod.PIN_BUNDLE).write_bytes(base_bundle_bytes)
old_main_sha = commit_all(stale_hist, "main before pin-bot rotation")

# Unrelated PR branched from old_main_sha (does not touch pin.rs or bundle).
git_run(stale_hist, "checkout", "-q", "-b", "unrelated-pr", old_main_sha)
(stale_hist / "README.md").write_text("unrelated PR change\n", encoding="utf-8")
unrelated_pr_head = commit_all(stale_hist, "docs: unrelated change")

# Pin-bot rotates main to NEW_DIGEST.
git_run(stale_hist, "checkout", "-q", "main")
(stale_hist / mod.PIN).write_text(valid_cand_text, encoding="utf-8")
(stale_hist / mod.PIN_BUNDLE).write_bytes(valid_cand_bundle)
rotated_main_sha = commit_all(stale_hist, "chore: rotate workspace image pin")

# Unrelated PR with stale base PASSES when --head-sha is supplied.
r = run_offline(
    "stale-base-unrelated-pass",
    base_pin_text,
    base_bundle_bytes,
    base_text=valid_cand_text,
    base_bundle=valid_cand_bundle,
    history_dir=stale_hist,
    base_sha_arg=rotated_main_sha,
    head_sha_arg=unrelated_pr_head,
)
assert r.returncode == 0 and "unchanged from base" in r.stdout, f"{r.stdout}{r.stderr}"

# Without --head-sha, stale candidate still fails closed.
r = run_offline(
    "stale-base-no-head-sha-fail",
    base_pin_text,
    base_bundle_bytes,
    base_text=valid_cand_text,
    base_bundle=valid_cand_bundle,
    history_dir=stale_hist,
    base_sha_arg=rotated_main_sha,
)
assert r.returncode != 0 and "previous digest did not rotate cleanly from base" in r.stderr, r.stderr

# Stale-base PR that tampers with pin.rs FAILS closed.
r = run_offline(
    "stale-base-tampered-pin-fail",
    base_pin_text.replace("pub const DIGEST", "pub const  DIGEST"),
    base_bundle_bytes,
    base_text=valid_cand_text,
    base_bundle=valid_cand_bundle,
    history_dir=stale_hist,
    base_sha_arg=rotated_main_sha,
    head_sha_arg=unrelated_pr_head,
)
assert r.returncode != 0, "tampered pin on stale base unexpectedly passed"

# Stale-base PR that deletes pin.sigstore.json FAILS closed.
r = run_offline(
    "stale-base-deleted-bundle-fail",
    base_pin_text,
    None,
    base_text=valid_cand_text,
    base_bundle=valid_cand_bundle,
    history_dir=stale_hist,
    base_sha_arg=rotated_main_sha,
    head_sha_arg=unrelated_pr_head,
)
assert r.returncode != 0 and "pin.sigstore.json is missing" in r.stderr, r.stderr

# Stale-base PR that rotates from old_main_sha (instead of rotated_main_sha) FAILS closed.
stale_rot_text = render_pin(stale_hist, OTHER_DIGEST, base_sha, [OLD_DIGEST])
stale_rot_bundle = sign_bundle_opts(priv, pub, OTHER_DIGEST, base_sha)
r = run_offline(
    "stale-base-bad-rotation-fail",
    stale_rot_text,
    stale_rot_bundle,
    base_text=valid_cand_text,
    base_bundle=valid_cand_bundle,
    history_dir=stale_hist,
    base_sha_arg=rotated_main_sha,
    head_sha_arg=unrelated_pr_head,
)
assert r.returncode != 0 and "previous digest did not rotate cleanly from base" in r.stderr, r.stderr

# Fresh PR modifying pin.rs with valid rotation from rotated_main_sha + Cosign PASSES.
next_rot_text = render_pin(stale_hist, OTHER_DIGEST, rotated_main_sha, [NEW_DIGEST, OLD_DIGEST])
next_rot_bundle = sign_bundle_opts(priv, pub, OTHER_DIGEST, rotated_main_sha)
git_run(stale_hist, "checkout", "-q", "-b", "pin-update-pr", rotated_main_sha)
(stale_hist / mod.PIN).write_text(next_rot_text, encoding="utf-8")
(stale_hist / mod.PIN_BUNDLE).write_bytes(next_rot_bundle)
pin_pr_head = commit_all(stale_hist, "chore: next workspace image pin")
r = run_offline(
    "fresh-pin-pr-valid-pass",
    next_rot_text,
    next_rot_bundle,
    base_text=valid_cand_text,
    base_bundle=valid_cand_bundle,
    history_dir=stale_hist,
    base_sha_arg=rotated_main_sha,
    head_sha_arg=pin_pr_head,
)
assert r.returncode == 0 and f"proved {OTHER_DIGEST}" in r.stdout, f"{r.stdout}{r.stderr}"

# Release/main `check --release` behaviour is unchanged: passes on fresh rotated_main_sha,
# fails on old_main_sha whose pin lags the workspace definition.
r_rel_ok = subprocess.run(
    [sys.executable, str(tool_path), "--root", str(stale_hist), "check", "--release", "--commit", rotated_main_sha],
    capture_output=True, text=True,
)
assert r_rel_ok.returncode == 0 and "fresh" in r_rel_ok.stdout, f"{r_rel_ok.stdout}{r_rel_ok.stderr}"
r_rel_stale = subprocess.run(
    [sys.executable, str(tool_path), "--root", str(stale_hist), "check", "--release", "--commit", old_main_sha],
    capture_output=True, text=True,
)
assert r_rel_stale.returncode != 0 and "differs from the published pin" in r_rel_stale.stderr, f"{r_rel_stale.stdout}{r_rel_stale.stderr}"
PY
  fail 'offline Sigstore bundle verification and fetch-bundle tests failed'

printf '[test-workspace-image-pin-verify] Workspace image pin signature verification passed\n'
