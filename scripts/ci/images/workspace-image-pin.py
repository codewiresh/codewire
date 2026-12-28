#!/usr/bin/env python3
"""Read, render and check the published workspace image pin.

The pin is crates/codewire-workspace-image/src/pin.rs. Rust consumers read its
constants; scripts read them through `show`. Only `render` writes it: the
post-publish proposal in support-images.yaml, or a person refreshing the pin
from a digest that workflow published.

`inputs_sha256` identifies the image definition: SHA-256 over the exact output
of `git ls-tree -r <commit> -- images/base images/workspace` (mode, type,
object ID, a tab and the path, one entry per line, in Git's order). The cw the
image carries is refreshed through its own runtime asset and is not part of it.

`platforms` records which platforms the published image index serves; the
proposal reads them from the index itself (`index-platforms`). Every pin serves
linux/amd64 (Dev and Production Sandboxes). A pin without linux/arm64 cannot
serve an Apple silicon Mac's local VMs: `check` and the policy core warn, and
`check --release` refuses it. The checks trust the pin's own `platforms`: only
the proposal, which read them from the published index, or `render` writes
the pin, and policy refuses any other edit.

Commands:
  show [--commit REV] [FIELD]      print the pin as JSON, or one field
  inputs-sha256 [--commit REV]     the image-definition identity at REV
  agents [--commit REV]            agent CLI versions the definition pins at REV
  index-platforms                  image platforms of the OCI index on stdin
  render --digest D --source-sha S --platforms P,...
                                   rewrite the pin for a published image
  check [--commit REV] [--release] canonical form, platforms and freshness
  verify-signature --commit REV --digest D --public-key PATH [--public]
                   [--expected-source-sha S] [--match-inputs-of REV]
                                   require a valid main-CI support signature
                                   naming an ancestor commit of REV
  verify-bundle --bundle PATH --public-key PATH --digest D --source-sha S
                                   offline cryptographic proof of a Sigstore
                                   v0.3 DSSE bundle against the support key
  verify-offline --base DIR --candidate DIR --public-key PATH
                 [--history DIR --base-sha SHA [--head-sha SHA]]
                                   offline protected-base proof of a candidate
                                   pin and its Sigstore bundle as data
  fetch-bundle --digest D --source-sha S --public-key PATH --output PATH
                                   fetch and verify the public GHCR Sigstore
                                   v0.3 bundle anonymously (no credentials)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PIN = "crates/codewire-workspace-image/src/pin.rs"
PIN_BUNDLE = "crates/codewire-workspace-image/pin.sigstore.json"
SUPPORT_PUBLIC_KEY = "scripts/ci/trust/codewire-support-signing.pub"
PUBLIC_REPOSITORY = "ghcr.io/codewiresh/workspace"
PUBLIC_REGISTRY_URL = "https://ghcr.io"
PUBLIC_REPO_PATH = "codewiresh/workspace"
SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
OCI_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
COSIGN_SIGN_PREDICATE_TYPE = "https://sigstore.dev/cosign/sign/v1"
MAX_PIN_BYTES = 64 * 1024
MAX_BUNDLE_BYTES = 64 * 1024
MAX_OCI_JSON_BYTES = 1024 * 1024
MAX_REFERRER_MANIFESTS = 32
INPUT_PATHS = ("images/base", "images/workspace")
# Agent name -> the npm package the workspace image installs it from.
AGENT_PACKAGES = {
    "claude": "@anthropic-ai/claude-code",
    "codex": "@openai/codex",
    "gemini": "@google/gemini-cli",
    "kimi": "@moonshot-ai/kimi-code",
    "pi": "@earendil-works/pi-coding-agent",
}
# Older cw releases send earlier canonical digests; keep this many.
MAX_PREVIOUS = 32
FIELDS = ("digest", "harbor-image", "public-image", "platforms", "source-sha",
          "inputs-sha256", "agents", "previous-digests")
# Platforms a workspace image may serve, in the pin's order.
PLATFORMS = ("linux/amd64", "linux/arm64")
REQUIRED_PLATFORM = "linux/amd64"
RELEASE_PLATFORMS = PLATFORMS
INDEX_MEDIA_TYPES = ("application/vnd.oci.image.index.v1+json",
                     "application/vnd.docker.distribution.manifest.list.v2+json")

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
REGISTRY_RE = re.compile(r"^[A-Za-z0-9.-]+(?::[0-9]+)?$")
VERIFIER_REL = Path("scripts/ci/images/verify-support-image-signatures.sh")


class PinError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PinError(message)


def git(root: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    require(result.returncode == 0, f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def show_file(root: Path, commit: str, path: str) -> str | None:
    result = subprocess.run(["git", "-C", str(root), "show", f"{commit}:{path}"],
                            capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def inputs_sha256(root: Path, commit: str) -> str:
    listing = git(root, "ls-tree", "-r", commit, "--", *INPUT_PATHS)
    require(listing.strip() != "", f"{commit} has no workspace image definition")
    return hashlib.sha256(listing.encode()).hexdigest()


def agent_versions(root: Path, commit: str) -> dict[str, str]:
    """Versions the image definition at `commit` installs, by agent name."""
    lock = show_file(root, commit, "images/workspace/agents/package-lock.json")
    versions: dict[str, str] = {}
    if lock is not None:
        packages = json.loads(lock).get("packages", {})
        for agent, package in AGENT_PACKAGES.items():
            entry = packages.get(f"node_modules/{package}")
            require(isinstance(entry, dict), f"agent lockfile does not install {package}")
            versions[agent] = entry.get("version", "")
    else:
        dockerfile = show_file(root, commit, "images/workspace/Dockerfile")
        require(dockerfile is not None, f"{commit} has no workspace Dockerfile")
        for agent, package in AGENT_PACKAGES.items():
            found = set(re.findall(re.escape(package) + r"@([0-9][0-9A-Za-z.+-]*)", dockerfile))
            require(len(found) == 1, f"workspace Dockerfile pins {package} {len(found)} times")
            versions[agent] = found.pop()
    for agent, version in versions.items():
        require(bool(VERSION_RE.match(version)), f"{agent} version {version!r} is not exact")
    return versions


def index_platforms(index) -> list[str]:
    """The image platforms of an OCI image index, in the pin's order.

    BuildKit's attestation manifests (provenance and SBOM) are not images:
    each must say unknown/unknown and reference an image entry of the same
    index, and is skipped. Anything else malformed is refused.
    """
    require(isinstance(index, dict) and index.get("mediaType") in INDEX_MEDIA_TYPES,
            "the published image is not an image index")
    manifests = index.get("manifests")
    require(isinstance(manifests, list) and manifests, "the image index lists no manifests")
    require(all(isinstance(manifest, dict) for manifest in manifests),
            "the image index has a malformed entry")
    images: dict[str, str] = {}
    attestations: list[str] = []
    for manifest in manifests:
        digest = manifest.get("digest")
        platform = manifest.get("platform")
        annotations = manifest.get("annotations") or {}
        require(isinstance(digest, str) and DIGEST_RE.match(digest) is not None
                and isinstance(platform, dict) and isinstance(annotations, dict),
                "the image index has a malformed entry")
        os_name, architecture = platform.get("os"), platform.get("architecture")
        variant = platform.get("variant")
        require(all(isinstance(value, str) for value in (os_name, architecture))
                and variant in (None, *(("v8",) if architecture == "arm64" else ())),
                f"the image index has a malformed platform {platform!r}")
        if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
            require((os_name, architecture) == ("unknown", "unknown"),
                    "an attestation manifest names a real platform")
            reference = annotations.get("vnd.docker.reference.digest")
            require(isinstance(reference, str), "an attestation manifest references no image")
            attestations.append(reference)
            continue
        name = f"{os_name}/{architecture}"
        require(name in PLATFORMS, f"the image index serves an unexpected platform {name}")
        require(name not in images.values(), f"the image index serves {name} twice")
        images[digest] = name
    for reference in attestations:
        require(reference in images, "an attestation manifest references no image of this index")
    return [name for name in PLATFORMS if name in images.values()]


def render(pin: dict) -> str:
    digest = pin["digest"]
    # One line, as rustfmt writes a short array.
    platforms = ", ".join(f'"{item}"' for item in pin["platforms"])
    agents = "".join(f'    ("{name}", "{version}"),\n' for name, version in pin["agents"].items())
    previous = "".join(f'    "{item}",\n' for item in pin["previous_digests"])
    return (
        "// Generated by scripts/ci/images/workspace-image-pin.py. Do not edit by hand:\n"
        "// the post-publish proposal rewrites this file and policy refuses other edits.\n"
        "\n"
        "/// Content digest of the published workspace image.\n"
        f'pub const DIGEST: &str = "{digest}";\n'
        "/// The image at the public GHCR mirror, pulled anonymously by local\n"
        "/// environments. A deployment pulls the same digest from its configured\n"
        "/// repository.\n"
        f'pub const PUBLIC_IMAGE: &str = "{PUBLIC_REPOSITORY}@{digest}";\n'
        "/// Platforms the published image index serves.\n"
        f"pub const PLATFORMS: &[&str] = &[{platforms}];\n"
        "/// Commit the image was built from.\n"
        f'pub const SOURCE_SHA: &str = "{pin["source_sha"]}";\n'
        "/// Identity of the image definition at `SOURCE_SHA`; see the generator.\n"
        f'pub const INPUTS_SHA256: &str = "{pin["inputs_sha256"]}";\n'
        "/// Agent CLI versions the image definition at `SOURCE_SHA` installs.\n"
        "pub const AGENT_VERSIONS: &[(&str, &str)] = &[\n"
        f"{agents}"
        "];\n"
        "/// Earlier published digests, newest first, that older clients may send.\n"
        + (f"pub const PREVIOUS_DIGESTS: &[&str] = &[\n{previous}];\n" if previous
           else "pub const PREVIOUS_DIGESTS: &[&str] = &[];\n")
    )


def validate(pin: dict) -> dict:
    require(bool(DIGEST_RE.match(pin["digest"])), "pin digest is not an exact sha256 digest")
    require(bool(SHA_RE.match(pin["source_sha"])), "pin source commit is not a full object ID")
    platforms = pin["platforms"]
    require(platforms == [name for name in PLATFORMS if name in platforms]
            and len(set(platforms)) == len(platforms) and set(platforms) <= set(PLATFORMS),
            "pin platforms are not a known, ordered set")
    require(REQUIRED_PLATFORM in platforms, f"pin does not serve {REQUIRED_PLATFORM}")
    require(bool(HEX64_RE.match(pin["inputs_sha256"])), "pin inputs_sha256 is not 64 hex")
    require(list(pin["agents"]) == sorted(AGENT_PACKAGES), "pin agents are not exactly the shipped agents")
    for agent, version in pin["agents"].items():
        require(bool(VERSION_RE.match(version)), f"pin {agent} version is not exact")
    previous = pin["previous_digests"]
    require(len(previous) <= MAX_PREVIOUS, "pin keeps too many previous digests")
    require(len(set(previous)) == len(previous), "pin previous digests repeat")
    require(pin["digest"] not in previous, "pin current digest is also listed as previous")
    for item in previous:
        require(bool(DIGEST_RE.match(item)), "pin previous digest is not an exact sha256 digest")
    return pin


def parse(text: str) -> dict:
    def one(name: str) -> str:
        found = re.findall(rf'^pub const {name}: &str = "([^"]*)";$', text, re.MULTILINE)
        require(len(found) == 1, f"pin does not define {name} exactly once")
        return found[0]

    def block(name: str, kind: str) -> str:
        if re.search(rf"^pub const {name}: &\[{kind}\] = &\[\];$", text, re.MULTILINE):
            return ""
        found = re.findall(rf"^pub const {name}: &\[{kind}\] = &\[\n(.*?)^\];$", text,
                           re.MULTILINE | re.DOTALL)
        require(len(found) == 1, f"pin does not define {name} exactly once")
        return found[0]

    agents = dict(re.findall(r'^    \("([a-z]+)", "([^"]*)"\),$', block("AGENT_VERSIONS", r"\(&str, &str\)"),
                             re.MULTILINE))
    previous = re.findall(r'^    "([^"]*)",$', block("PREVIOUS_DIGESTS", "&str"), re.MULTILINE)
    found = re.findall(r'^pub const PLATFORMS: &\[&str\] = &\[(.*)\];$', text, re.MULTILINE)
    require(len(found) == 1, "pin does not define PLATFORMS exactly once")
    platforms = re.findall(r'"([^"]*)"', found[0])
    pin = validate({
        "digest": one("DIGEST"),
        "platforms": platforms,
        "source_sha": one("SOURCE_SHA"),
        "inputs_sha256": one("INPUTS_SHA256"),
        "agents": agents,
        "previous_digests": previous,
    })
    require(one("PUBLIC_IMAGE") == f"{PUBLIC_REPOSITORY}@{pin['digest']}", "pin public image is not the digest")
    require(render(pin) == text, "pin is not in the generator's exact form; regenerate it with `render`")
    return pin


def read_pin(root: Path, commit: str | None) -> dict:
    if commit is None:
        path = root / PIN
        require(path.is_file() and not path.is_symlink(), f"{PIN} is missing")
        text = path.read_text(encoding="utf-8")
    else:
        text = show_file(root, commit, PIN)
        require(text is not None, f"{commit} has no {PIN}")
    return parse(text)


def harbor_repository() -> str:
    """The workspace repository on the registry CI names in CODEWIRE_IMAGE_REGISTRY."""
    host = os.environ.get("CODEWIRE_IMAGE_REGISTRY", "")
    require(bool(host), "CODEWIRE_IMAGE_REGISTRY must name the image registry host")
    return f"{host}/codewire/workspace"


def field(pin: dict, name: str):
    if name == "harbor-image":
        return f"{harbor_repository()}@{pin['digest']}"
    return {
        "digest": pin["digest"],
        "public-image": f"{PUBLIC_REPOSITORY}@{pin['digest']}",
        "platforms": pin["platforms"],
        "source-sha": pin["source_sha"],
        "inputs-sha256": pin["inputs_sha256"],
        "agents": pin["agents"],
        "previous-digests": pin["previous_digests"],
    }[name]


def freshness(root: Path, pin: dict, commit: str) -> str | None:
    """None when the pin was built from the definition at `commit`."""
    current = inputs_sha256(root, commit)
    if current == pin["inputs_sha256"]:
        return None
    return (f"the workspace image definition at {commit} differs from the published pin "
            f"(built from {pin['source_sha'][:12]}); support-images publishes the image "
            "after merge and proposes the new pin")


def run_bounded(command: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise PinError(f"command timed out after {int(timeout)} s: {command[0]}") from None


def resolve_commit(root: Path, rev: str) -> str:
    result = run_bounded(["git", "-C", str(root), "rev-parse", "--verify", f"{rev}^{{commit}}"], 60)
    require(result.returncode == 0, f"unknown commit {rev!r}: {result.stderr.strip()}")
    sha = result.stdout.strip()
    require(bool(SHA_RE.match(sha)), f"unexpected commit object ID {sha!r}")
    return sha


def is_ancestor(root: Path, ancestor: str, descendant: str) -> bool:
    result = run_bounded(["git", "-C", str(root), "merge-base", "--is-ancestor", ancestor, descendant], 60)
    return result.returncode == 0


def tree_regular_file(root: Path, rel: str, max_bytes: int = MAX_PIN_BYTES) -> bytes | None:
    """Read `rel` under `root` as data, rejecting symlinks at any path component."""
    require(root.is_dir() and not root.is_symlink(), f"tree root is not a regular directory: {root}")
    root_real = root.resolve()
    current = root_real
    parts = Path(rel).parts
    require(bool(parts) and not Path(rel).is_absolute() and ".." not in parts,
            f"invalid relative path: {rel}")
    for idx, part in enumerate(parts):
        current = current / part
        if current.is_symlink():
            raise PinError(f"{rel} is missing or a symlink")
        if idx < len(parts) - 1:
            if not current.exists():
                return None
            require(current.is_dir(), f"{rel} parent is not a directory")
        else:
            if not current.exists():
                return None
            require(current.is_file(), f"{rel} is not a regular file")
    resolved = current.resolve()
    require(resolved.is_relative_to(root_real), f"{rel} resolves outside {root}")
    data = resolved.read_bytes()
    require(len(data) <= max_bytes, f"{rel} exceeds maximum size ({max_bytes} bytes)")
    return data


def public_key_hint(public_key: Path) -> str:
    """Cosign/Sigstore v0.3 publicKey.hint: base64(SHA-256(SubjectPublicKeyInfo DER))."""
    require(public_key.is_file() and not public_key.is_symlink(),
            f"support signing public key is missing or a symbolic link: {public_key}")
    try:
        completed = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", str(public_key), "-outform", "DER"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise PinError("openssl timed out reading support signing public key") from None
    except FileNotFoundError:
        raise PinError("openssl is required for offline support signature verification") from None
    require(completed.returncode == 0 and bool(completed.stdout),
            f"support signing public key is invalid: {completed.stderr.decode('utf-8', 'replace').strip()}")
    return base64.b64encode(hashlib.sha256(completed.stdout).digest()).decode("ascii")


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSEv1 Pre-Authentication Encoding over payloadType and decoded payload bytes."""
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii")
        + b" "
        + pt
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def verify_sigstore_bundle(
    bundle_bytes: bytes,
    public_key: Path,
    digest: str,
    source_sha: str,
    *,
    family: str = "workspace",
) -> dict:
    """Verify a Cosign Sigstore v0.3 DSSE bundle offline against `public_key`."""
    require(bool(DIGEST_RE.match(digest)), f"not a sha256 digest: {digest!r}")
    require(bool(SHA_RE.match(source_sha)), f"not a full source commit SHA: {source_sha!r}")
    require(0 < len(bundle_bytes) <= MAX_BUNDLE_BYTES,
            f"Sigstore bundle size is invalid ({len(bundle_bytes)} bytes)")
    expected_hint = public_key_hint(public_key)
    try:
        bundle = json.loads(bundle_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PinError(f"Sigstore bundle is not valid UTF-8 JSON: {error}") from None
    require(isinstance(bundle, dict), "Sigstore bundle must be a JSON object")
    require(bundle.get("mediaType") == SIGSTORE_BUNDLE_MEDIA_TYPE,
            f"Sigstore bundle has unsupported mediaType: {bundle.get('mediaType')!r}")

    verif = bundle.get("verificationMaterial")
    require(isinstance(verif, dict), "Sigstore bundle is missing verificationMaterial")
    pub_mat = verif.get("publicKey")
    require(isinstance(pub_mat, dict), "Sigstore bundle verificationMaterial is missing publicKey")
    hint = pub_mat.get("hint")
    require(isinstance(hint, str) and hint == expected_hint,
            "Sigstore bundle publicKey.hint does not match the trusted support signing key")

    envelope = bundle.get("dsseEnvelope")
    require(isinstance(envelope, dict), "Sigstore bundle is missing dsseEnvelope")
    payload_type = envelope.get("payloadType")
    require(payload_type == DSSE_PAYLOAD_TYPE,
            f"Sigstore bundle has unexpected DSSE payloadType: {payload_type!r}")
    payload_b64 = envelope.get("payload")
    require(isinstance(payload_b64, str) and bool(payload_b64),
            "Sigstore bundle dsseEnvelope is missing payload")
    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except ValueError as error:
        raise PinError(f"Sigstore bundle payload is not valid base64: {error}") from None
    require(0 < len(payload_bytes) <= 32768,
            f"Sigstore bundle decoded payload size is invalid ({len(payload_bytes)} bytes)")

    signatures = envelope.get("signatures")
    require(isinstance(signatures, list) and len(signatures) == 1,
            "Sigstore bundle dsseEnvelope must contain exactly one signature")
    sig_entry = signatures[0]
    require(isinstance(sig_entry, dict) and isinstance(sig_entry.get("sig"), str) and bool(sig_entry["sig"]),
            "Sigstore bundle signature entry is malformed")
    try:
        sig_bytes = base64.b64decode(sig_entry["sig"], validate=True)
    except ValueError as error:
        raise PinError(f"Sigstore bundle signature is not valid base64: {error}") from None
    require(0 < len(sig_bytes) <= 1024,
            f"Sigstore bundle signature length is invalid ({len(sig_bytes)} bytes)")

    pae = dsse_pae(payload_type, payload_bytes)
    with tempfile.TemporaryDirectory(prefix="codewire-bundle-verify-") as tmp:
        os.chmod(tmp, 0o700)
        pae_path = Path(tmp) / "pae.bin"
        sig_path = Path(tmp) / "sig.der"
        pae_path.write_bytes(pae)
        sig_path.write_bytes(sig_bytes)
        try:
            verified = subprocess.run(
                [
                    "openssl", "dgst", "-sha256",
                    "-verify", str(public_key),
                    "-signature", str(sig_path),
                    str(pae_path),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            raise PinError("openssl timed out verifying Sigstore bundle signature") from None
    require(verified.returncode == 0 and verified.stdout.strip() == "Verified OK",
            "Sigstore bundle cryptographic signature failed verification against the trusted support key")

    try:
        statement = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PinError(f"Sigstore bundle DSSE payload is not valid JSON: {error}") from None
    require(isinstance(statement, dict), "Sigstore bundle statement must be a JSON object")
    require(statement.get("_type") == INTOTO_STATEMENT_TYPE,
            f"Sigstore bundle statement has unexpected _type: {statement.get('_type')!r}")
    require(statement.get("predicateType") == COSIGN_SIGN_PREDICATE_TYPE,
            f"Sigstore bundle statement has unexpected predicateType: {statement.get('predicateType')!r}")
    subjects = statement.get("subject")
    require(isinstance(subjects, list) and len(subjects) == 1 and isinstance(subjects[0], dict),
            "Sigstore bundle statement must name exactly one subject")
    subject = subjects[0]
    subj_digest = subject.get("digest")
    expected_hex = digest.removeprefix("sha256:")
    require(isinstance(subj_digest, dict) and subj_digest.get("sha256") == expected_hex,
            f"Sigstore bundle subject digest does not match pinned digest {digest}")
    annotations = subject.get("annotations")
    require(isinstance(annotations, dict), "Sigstore bundle subject is missing annotations")
    require(annotations.get("dev.codewire.image-family") == family,
            f"Sigstore bundle image-family is {annotations.get('dev.codewire.image-family')!r}, expected {family!r}")
    require(annotations.get("dev.codewire.verified") == "main-ci",
            f"Sigstore bundle is not main-CI verified: {annotations.get('dev.codewire.verified')!r}")
    require(annotations.get("dev.codewire.source-sha") == source_sha,
            f"Sigstore bundle source-sha {annotations.get('dev.codewire.source-sha')!r} does not match pin {source_sha}")
    return bundle


def unique_merge_base(root: Path, base_sha: str, head_sha: str) -> str | None:
    """Return the unique merge-base commit of `base_sha` and `head_sha`, or None."""
    result = run_bounded(
        ["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", "merge-base", "--all", base_sha, head_sha],
        60,
    )
    if result.returncode != 0:
        return None
    bases = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if len(bases) != 1 or not SHA_RE.match(bases[0]):
        return None
    return bases[0]


def git_regular_blob(root: Path, commit: str, rel: str, max_bytes: int) -> tuple[bool, bytes | None]:
    """Read `rel` at `commit` as raw bytes when absent or a regular file blob."""
    ls = run_bounded(
        ["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", "ls-tree", "-z", commit, "--", rel],
        60,
    )
    if ls.returncode != 0:
        return False, None
    entries = [entry for entry in ls.stdout.split("\0") if entry]
    if not entries:
        return True, None
    if len(entries) != 1 or "\t" not in entries[0]:
        return False, None
    meta, path = entries[0].split("\t", 1)
    parts = meta.split(" ")
    if len(parts) != 3 or path != rel:
        return False, None
    mode, obj_type, oid = parts
    if mode not in ("100644", "100755") or obj_type != "blob" or not SHA_RE.match(oid):
        return False, None
    try:
        blob = subprocess.run(
            ["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", "cat-file", "blob", oid],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        return False, None
    if blob.returncode != 0 or len(blob.stdout) > max_bytes:
        return False, None
    return True, blob.stdout


def verify_offline(
    base: Path,
    candidate: Path,
    public_key: Path,
    *,
    history: Path | None = None,
    base_sha: str | None = None,
    head_sha: str | None = None,
) -> tuple[bool, dict | None]:
    """Prove a candidate workspace pin and its Sigstore bundle offline from protected base."""
    base_pin_bytes = tree_regular_file(base, PIN)
    cand_pin_bytes = tree_regular_file(candidate, PIN)
    base_bundle_bytes = tree_regular_file(base, PIN_BUNDLE, MAX_BUNDLE_BYTES)
    cand_bundle_bytes = tree_regular_file(candidate, PIN_BUNDLE, MAX_BUNDLE_BYTES)
    if cand_pin_bytes == base_pin_bytes and cand_bundle_bytes == base_bundle_bytes:
        return False, None

    # A pull request branched from an earlier main commit carries that
    # merge-base's pin and bundle when pin-bot rotates main in the meantime.
    # If the candidate's pin and bundle are byte-identical to the unique
    # merge-base of BASE_SHA and HEAD_SHA (a trusted ancestor of protected
    # base), the PR did not modify them and merging it preserves main's pin.
    if (
        history is not None
        and history.is_dir()
        and not history.is_symlink()
        and isinstance(base_sha, str)
        and bool(SHA_RE.match(base_sha))
        and isinstance(head_sha, str)
        and bool(SHA_RE.match(head_sha))
    ):
        mb = unique_merge_base(history, base_sha, head_sha)
        if mb is not None and mb != base_sha:
            pin_ok, mb_pin_bytes = git_regular_blob(history, mb, PIN, MAX_PIN_BYTES)
            bundle_ok, mb_bundle_bytes = git_regular_blob(history, mb, PIN_BUNDLE, MAX_BUNDLE_BYTES)
            if pin_ok and bundle_ok and cand_pin_bytes == mb_pin_bytes and cand_bundle_bytes == mb_bundle_bytes:
                return False, None

    # A pull request that changes the workspace pin may not also change the
    # trust key that proves it.
    require(
        tree_regular_file(candidate, SUPPORT_PUBLIC_KEY) == tree_regular_file(base, SUPPORT_PUBLIC_KEY),
        f"a pull request that changes the workspace pin may not also change {SUPPORT_PUBLIC_KEY}",
    )
    require(cand_pin_bytes is not None, f"candidate {PIN} is missing")
    require(cand_bundle_bytes is not None,
            f"candidate {PIN_BUNDLE} is missing; every workspace pin update must carry its signed Cosign bundle")

    cand_pin = parse(cand_pin_bytes.decode("utf-8"))
    missing_plat = [p for p in RELEASE_PLATFORMS if p not in cand_pin["platforms"]]
    require(not missing_plat, f"candidate pin does not serve {', '.join(missing_plat)}")

    if base_pin_bytes is not None:
        base_pin = parse(base_pin_bytes.decode("utf-8"))
        if cand_pin["digest"] != base_pin["digest"]:
            require(
                bool(cand_pin["previous_digests"]) and cand_pin["previous_digests"][0] == base_pin["digest"],
                "previous digest did not rotate cleanly from base",
            )

    require(
        history is not None and history.is_dir() and not history.is_symlink()
        and isinstance(base_sha, str) and bool(SHA_RE.match(base_sha)),
        "protected base git history and BASE_SHA are required to prove a changed workspace pin",
    )
    src = cand_pin["source_sha"]
    require(is_ancestor(history, src, base_sha),
            f"SOURCE_SHA {src} is not an ancestor of protected base {base_sha}")
    expected_inputs = inputs_sha256(history, src)
    require(cand_pin["inputs_sha256"] == expected_inputs, f"INPUTS_SHA256 mismatch for {src}")
    expected_agents = dict(sorted(agent_versions(history, src).items()))
    require(cand_pin["agents"] == expected_agents, f"AGENT_VERSIONS mismatch for {src}")

    verify_sigstore_bundle(cand_bundle_bytes, public_key, cand_pin["digest"], src)
    return True, cand_pin


def _http_get_bounded(url: str, headers: dict[str, str], max_bytes: int, timeout: float = 30.0) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(max_bytes + 1)
            require(len(data) <= max_bytes, f"registry response from {url} exceeded {max_bytes} bytes")
            return resp.status, data
    except urllib.error.HTTPError as error:
        return error.code, b""
    except urllib.error.URLError as error:
        raise PinError(f"anonymous registry request to {url} failed: {error.reason}") from None


def fetch_bundle(
    digest: str,
    source_sha: str,
    public_key: Path,
    output: Path,
    *,
    registry_url: str = PUBLIC_REGISTRY_URL,
    repository: str = PUBLIC_REPO_PATH,
) -> dict:
    """Fetch and verify the public GHCR Sigstore v0.3 bundle anonymously (zero credentials)."""
    require(bool(DIGEST_RE.match(digest)), f"not a sha256 digest: {digest!r}")
    require(bool(SHA_RE.match(source_sha)), f"not a full source commit SHA: {source_sha!r}")
    parsed = urllib.parse.urlparse(registry_url)
    host = parsed.hostname or ""
    if parsed.scheme == "https":
        require(host == "ghcr.io", f"unsupported HTTPS registry host for anonymous bundle fetch: {host!r}")
    elif parsed.scheme == "http":
        require(host in ("127.0.0.1", "localhost"),
                f"HTTP bundle fetch is only allowed against loopback test registries, got {host!r}")
    else:
        raise PinError(f"unsupported registry URL scheme: {parsed.scheme!r}")
    require(bool(re.fullmatch(r"[a-z0-9._-]+/[a-z0-9._/-]+", repository)),
            f"invalid repository path: {repository!r}")
    base_url = registry_url.rstrip("/")

    headers: dict[str, str] = {}
    if parsed.scheme == "https":
        tok_url = f"{base_url}/token?service={urllib.parse.quote(host)}&scope={urllib.parse.quote(f'repository:{repository}:pull')}"
        status, tok_body = _http_get_bounded(tok_url, {}, MAX_OCI_JSON_BYTES)
        require(status == 200, f"anonymous registry token request failed with HTTP {status}")
        try:
            tok = json.loads(tok_body.decode("utf-8")).get("token", "")
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise PinError(f"malformed anonymous registry token response: {error}") from None
        require(isinstance(tok, str) and bool(tok), "anonymous registry token response contained no token")
        headers["Authorization"] = f"Bearer {tok}"

    accept_index = f"{OCI_INDEX_MEDIA_TYPE}, {OCI_MANIFEST_MEDIA_TYPE}"
    ref_status, ref_body = _http_get_bounded(
        f"{base_url}/v2/{repository}/referrers/{digest}",
        {**headers, "Accept": accept_index},
        MAX_OCI_JSON_BYTES,
    )
    if ref_status == 404:
        fallback_tag = f"sha256-{digest.removeprefix('sha256:')}"
        ref_status, ref_body = _http_get_bounded(
            f"{base_url}/v2/{repository}/manifests/{fallback_tag}",
            {**headers, "Accept": accept_index},
            MAX_OCI_JSON_BYTES,
        )
    require(ref_status == 200, f"no OCI referrers index found for {repository}@{digest} (HTTP {ref_status})")
    try:
        index = json.loads(ref_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PinError(f"OCI referrers index is not valid JSON: {error}") from None
    manifests = index.get("manifests") if isinstance(index, dict) else None
    require(isinstance(manifests, list) and bool(manifests),
            f"OCI referrers index for {repository}@{digest} lists no referrer manifests")
    require(len(manifests) <= MAX_REFERRER_MANIFESTS,
            f"OCI referrers index has too many manifests ({len(manifests)})")

    last_error = "no Sigstore v0.3 bundle referrer found"
    for desc in manifests:
        if not isinstance(desc, dict) or desc.get("artifactType") != SIGSTORE_BUNDLE_MEDIA_TYPE:
            continue
        mdigest = desc.get("digest")
        if not isinstance(mdigest, str) or not DIGEST_RE.match(mdigest):
            continue
        mtype = desc.get("mediaType") or OCI_MANIFEST_MEDIA_TYPE
        m_status, m_body = _http_get_bounded(
            f"{base_url}/v2/{repository}/manifests/{mdigest}",
            {**headers, "Accept": str(mtype)},
            MAX_OCI_JSON_BYTES,
        )
        if m_status != 200:
            last_error = f"referrer manifest {mdigest} returned HTTP {m_status}"
            continue
        if f"sha256:{hashlib.sha256(m_body).hexdigest()}" != mdigest:
            last_error = f"referrer manifest {mdigest} failed digest check"
            continue
        try:
            manifest = json.loads(m_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            last_error = f"referrer manifest {mdigest} is not valid JSON"
            continue
        layers = manifest.get("layers") if isinstance(manifest, dict) else None
        if not isinstance(layers, list):
            continue
        for layer in layers:
            if not isinstance(layer, dict) or layer.get("mediaType") != SIGSTORE_BUNDLE_MEDIA_TYPE:
                continue
            ldigest = layer.get("digest")
            if not isinstance(ldigest, str) or not DIGEST_RE.match(ldigest):
                continue
            b_status, blob = _http_get_bounded(
                f"{base_url}/v2/{repository}/blobs/{ldigest}",
                headers,
                MAX_BUNDLE_BYTES,
            )
            if b_status != 200:
                last_error = f"bundle blob {ldigest} returned HTTP {b_status}"
                continue
            if f"sha256:{hashlib.sha256(blob).hexdigest()}" != ldigest:
                last_error = f"bundle blob {ldigest} failed digest check"
                continue
            try:
                bundle = verify_sigstore_bundle(blob, public_key, digest, source_sha)
            except PinError as error:
                last_error = str(error)
                continue
            canonical = (json.dumps(bundle, indent=2, sort_keys=True) + "\n").encode("utf-8")
            verify_sigstore_bundle(canonical, public_key, digest, source_sha)
            require(not output.is_symlink(), f"output path must not be a symbolic link: {output}")
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(canonical)
            return bundle

    raise PinError(f"could not fetch a verified main-CI support Sigstore bundle for {repository}@{digest}: {last_error}")


def verify_signature(
    root: Path,
    commit: str,
    digest: str,
    public_key: Path,
    *,
    public: bool = False,
    registry: str = "",
    expected_source_sha: str | None = None,
    match_inputs_of: str | None = None,
) -> str:
    """Require a valid main-CI-verified support signature on `digest` naming an ancestor of `commit`."""
    base_sha = resolve_commit(root, commit)
    require(bool(DIGEST_RE.match(digest)), f"not a sha256 digest: {digest!r}")
    require(public_key.is_file() and not public_key.is_symlink(),
            f"support signing public key is missing or a symbolic link: {public_key}")
    verifier = root / VERIFIER_REL
    require(verifier.is_file() and not verifier.is_symlink(),
            f"support signature verifier is missing or a symbolic link: {verifier}")
    if expected_source_sha is not None:
        require(bool(SHA_RE.match(expected_source_sha)),
                f"--expected-source-sha must be a full object ID: {expected_source_sha!r}")
    expected_inputs = None
    if match_inputs_of is not None:
        expected_inputs = inputs_sha256(root, resolve_commit(root, match_inputs_of))
    if public:
        reference = f"{PUBLIC_REPOSITORY}@{digest}"
    else:
        require(bool(REGISTRY_RE.match(registry)), f"not a registry host: {registry!r}")
        reference = f"{registry}/codewire/workspace@{digest}"
    timeout_raw = os.environ.get("CODEWIRE_SUPPORT_SIGNATURE_VERIFY_TIMEOUT", "600")
    try:
        timeout = float(timeout_raw)
    except ValueError:
        raise PinError(f"invalid verifier timeout: {timeout_raw!r}") from None
    require(timeout > 0, "verifier timeout must be positive")
    completed = run_bounded([str(verifier), "--workspace", reference, str(public_key)], timeout)
    if completed.returncode != 0:
        raise PinError(f"{reference} is missing or has no valid main-CI-verified support signature: "
                       f"{completed.stderr.strip()[-400:]}")
    for source in completed.stdout.split():
        if not SHA_RE.match(source):
            continue
        if expected_source_sha is not None and source != expected_source_sha:
            continue
        if not is_ancestor(root, source, base_sha):
            continue
        if expected_inputs is not None and inputs_sha256(root, source) != expected_inputs:
            continue
        return source
    if expected_source_sha is not None:
        raise PinError(f"no main-CI-verified support signature of {reference} names expected source "
                       f"{expected_source_sha} contained in {base_sha}")
    if expected_inputs is not None:
        raise PinError(f"no main-CI-verified support signature of {reference} names a source in "
                       f"{base_sha} with matching workspace inputs")
    raise PinError(f"no main-CI-verified support signature of {reference} names a source that "
                   f"{base_sha} contains")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=os.environ.get("CODEWIRE_WORKSPACE_PIN_ROOT", str(ROOT)))
    commands = parser.add_subparsers(dest="command", required=True)
    show_parser = commands.add_parser("show")
    show_parser.add_argument("--commit")
    show_parser.add_argument("field", nargs="?", choices=FIELDS)
    for name in ("inputs-sha256", "agents"):
        commands.add_parser(name).add_argument("--commit", default="HEAD")
    commands.add_parser("index-platforms")
    render_parser = commands.add_parser("render")
    render_parser.add_argument("--digest", required=True)
    render_parser.add_argument("--source-sha", required=True)
    render_parser.add_argument("--platforms", required=True,
                               help="comma-separated platforms the published index serves")
    check_parser = commands.add_parser("check")
    check_parser.add_argument("--commit")
    check_parser.add_argument("--release", action="store_true")
    verify_parser = commands.add_parser("verify-signature")
    verify_parser.add_argument("--commit", required=True)
    verify_parser.add_argument("--digest", required=True)
    verify_parser.add_argument("--public-key", required=True)
    verify_parser.add_argument("--public", action="store_true",
                               help="verify the public GHCR mirror digest anonymously")
    verify_parser.add_argument("--registry", default="")
    verify_parser.add_argument("--expected-source-sha")
    verify_parser.add_argument("--match-inputs-of")
    bundle_parser = commands.add_parser("verify-bundle")
    bundle_parser.add_argument("--bundle", required=True)
    bundle_parser.add_argument("--public-key", required=True)
    bundle_parser.add_argument("--digest", required=True)
    bundle_parser.add_argument("--source-sha", required=True)
    offline_parser = commands.add_parser("verify-offline")
    offline_parser.add_argument("--base", required=True)
    offline_parser.add_argument("--candidate", required=True)
    offline_parser.add_argument("--public-key", required=True)
    offline_parser.add_argument("--history")
    offline_parser.add_argument("--base-sha")
    offline_parser.add_argument("--head-sha")
    fetch_parser = commands.add_parser("fetch-bundle")
    fetch_parser.add_argument("--digest", required=True)
    fetch_parser.add_argument("--source-sha", required=True)
    fetch_parser.add_argument("--public-key", required=True)
    fetch_parser.add_argument("--output", required=True)
    fetch_parser.add_argument("--registry-url", default=PUBLIC_REGISTRY_URL)
    fetch_parser.add_argument("--repository", default=PUBLIC_REPO_PATH)
    args = parser.parse_args(argv)
    root = Path(args.root)
    try:
        if args.command == "show":
            pin = read_pin(root, args.commit)
            # The Harbor reference needs CI's registry; the whole pin shows
            # it only when CODEWIRE_IMAGE_REGISTRY names one.
            shown = [name for name in FIELDS
                     if name != "harbor-image" or os.environ.get("CODEWIRE_IMAGE_REGISTRY")]
            value = field(pin, args.field) if args.field else {name: field(pin, name) for name in shown}
            print(value if isinstance(value, str) else json.dumps(value, sort_keys=True))
        elif args.command == "inputs-sha256":
            print(inputs_sha256(root, args.commit))
        elif args.command == "agents":
            print(json.dumps(agent_versions(root, args.commit), sort_keys=True))
        elif args.command == "index-platforms":
            try:
                index = json.load(sys.stdin)
            except json.JSONDecodeError as error:
                raise PinError(f"the image index is not JSON: {error}") from None
            print(",".join(index_platforms(index)))
        elif args.command == "render":
            require(bool(DIGEST_RE.match(args.digest)), "--digest must be an exact sha256 digest")
            require(bool(SHA_RE.match(args.source_sha)), "--source-sha must be a full object ID")
            old = read_pin(root, None)
            previous = [old["digest"], *old["previous_digests"]] if old["digest"] != args.digest \
                else list(old["previous_digests"])
            previous = [item for item in dict.fromkeys(previous) if item != args.digest][:MAX_PREVIOUS]
            pin = validate({
                "digest": args.digest,
                "platforms": args.platforms.split(","),
                "source_sha": args.source_sha,
                "inputs_sha256": inputs_sha256(root, args.source_sha),
                "agents": dict(sorted(agent_versions(root, args.source_sha).items())),
                "previous_digests": previous,
            })
            text = render(pin)
            (root / PIN).write_text(text, encoding="utf-8")
            parse(text)
            print(f"workspace image pin: {args.digest} from {args.source_sha}")
        elif args.command == "check":
            commit = args.commit or "HEAD"
            pin = read_pin(root, args.commit)
            missing = [name for name in RELEASE_PLATFORMS if name not in pin["platforms"]]
            if missing:
                message = (f"the pinned image does not serve {', '.join(missing)}; local VMs on "
                           "Apple silicon need a multi-platform workspace image")
                if args.release:
                    print(f"workspace image pin: {message}", file=sys.stderr)
                    return 1
                print(f"::warning::workspace image pin: {message}")
            stale = freshness(root, pin, commit)
            if stale is None:
                print(f"workspace image pin: fresh ({pin['digest']} from {pin['source_sha'][:12]})")
            elif args.release:
                print(f"workspace image pin: {stale}; land the proposed pin before releasing",
                      file=sys.stderr)
                return 1
            else:
                print(f"::warning::workspace image pin: {stale}")
        elif args.command == "verify-signature":
            registry = args.registry or os.environ.get("CODEWIRE_IMAGE_REGISTRY", "")
            accepted = verify_signature(
                root,
                args.commit,
                args.digest,
                Path(args.public_key),
                public=args.public,
                registry=registry,
                expected_source_sha=args.expected_source_sha,
                match_inputs_of=args.match_inputs_of,
            )
            print(f"workspace image pin: {args.digest} carries a main-CI-verified support signature from {accepted}")
        elif args.command == "verify-bundle":
            bundle_path = Path(args.bundle)
            require(bundle_path.is_file() and not bundle_path.is_symlink(),
                    f"Sigstore bundle is missing or a symbolic link: {bundle_path}")
            verify_sigstore_bundle(
                bundle_path.read_bytes(),
                Path(args.public_key),
                args.digest,
                args.source_sha,
            )
            print(f"workspace image pin: verified offline Sigstore bundle for {args.digest} from {args.source_sha[:12]}")
        elif args.command == "verify-offline":
            proved, cand_pin = verify_offline(
                Path(args.base),
                Path(args.candidate),
                Path(args.public_key),
                history=Path(args.history) if args.history else None,
                base_sha=args.base_sha,
                head_sha=args.head_sha,
            )
            if not proved or cand_pin is None:
                print("workspace image pin: unchanged from base; nothing to prove")
            else:
                print(f"workspace image pin: proved {cand_pin['digest']} from {cand_pin['source_sha'][:12]} (offline Cosign bundle verified)")
        elif args.command == "fetch-bundle":
            fetch_bundle(
                args.digest,
                args.source_sha,
                Path(args.public_key),
                Path(args.output),
                registry_url=args.registry_url,
                repository=args.repository,
            )
            print(f"workspace image pin: fetched and verified Sigstore bundle for {args.digest} from {args.source_sha[:12]}")
    except PinError as error:
        print(f"workspace image pin: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
