#!/usr/bin/env python3
"""Generate, push, Cosign-sign, and verify release-manifest:<source_sha> (#8904).

Implements the closed `schemaVersion: 2` OCI 1.1 release-manifest contract:
- Repository: `<registry>/codewire/release-manifest:<source_sha>`
- Artifact type: `application/vnd.codewire.release-manifest.v1+json`
- Empty OCI config: `application/vnd.oci.empty.v1+json` (`{}`)
- Cosign signature on `@sha256:<manifest_digest>` with mandatory annotations:
    dev.codewire.image-family=release-manifest
    dev.codewire.source-sha=<source_sha>
    dev.codewire.verified=main-ci
    dev.codewire.main-ci-run=<ci_run_id>

Subcommands:
  generate  Assemble and validate a canonical schemaVersion 2 manifest JSON.
  validate  Fail-closed schema and optional input-fingerprint validation.
  publish   Push OCI 1.1 artifact by digest + tag and Cosign-sign by digest.
  verify    Fail-closed verification of OCI artifact, schema, Cosign signatures,
            recomputed input fingerprints, git ancestry, and OS-scan attestations.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
SCHEMA_VERSION = 2
SOURCE_REPOSITORY = "codewire/codewire"
OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
DOCKER_MANIFEST_LIST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.list.v2+json"
DOCKER_MANIFEST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.v2+json"
OCI_IMAGE_ACCEPT = ", ".join(
    (
        OCI_INDEX_MEDIA_TYPE,
        OCI_MANIFEST_MEDIA_TYPE,
        DOCKER_MANIFEST_LIST_MEDIA_TYPE,
        DOCKER_MANIFEST_MEDIA_TYPE,
    )
)
OCI_EMPTY_CONFIG_MEDIA_TYPE = "application/vnd.oci.empty.v1+json"
RELEASE_MANIFEST_MEDIA_TYPE = "application/vnd.codewire.release-manifest.v1+json"
EMPTY_CONFIG_BYTES = b"{}"
EMPTY_CONFIG_DIGEST = "sha256:" + hashlib.sha256(EMPTY_CONFIG_BYTES).hexdigest()
EXPECTED_OS_SCAN_SUPPLYCHAIN = "47a53e3035dbbd040f3249bd2ac858617a7c8fd7"
WORKSPACE_DISK_VERITY_ROOT_HASH_KEY = "sh.codewire.workspace-disk.verity-root-hash"
WORKSPACE_DISK_VERITY_SALT_KEY = "sh.codewire.workspace-disk.verity-salt"
WORKSPACE_DISK_VERITY_DATA_BLOCKS_KEY = "sh.codewire.workspace-disk.verity-data-blocks"
IMAGE_DISK_DOMAIN = b"codewire-local-image-disk-v1\0"
IMAGE_DISK_FORMAT_VERSION = 1
SETUP_ARCHITECTURE_BYTES: dict[str, int] = {
    "amd64": 1,
    "arm64": 2,
}

REQUIRED_COMPONENTS: tuple[str, ...] = (
    "dashboard",
    "derp",
    "daemon",
    "services",
    "mesh",
    "pod-runtime",
    "cw-metal-worker",
    "cw-egress",
    "kvm-device-plugin",
    "workspace",
    "workspace-disk",
)
OPTIONAL_COMPONENTS: tuple[str, ...] = ("trustee-custody",)
COMPONENT_REPOS: dict[str, str] = {
    "dashboard": "codewire/dashboard",
    "derp": "codewire/derp",
    "daemon": "codewire/daemon",
    "services": "codewire/services",
    "mesh": "codewire/mesh",
    "pod-runtime": "codewire/pod-runtime",
    "cw-metal-worker": "codewire/metal-worker",
    "cw-egress": "codewire/egress",
    "kvm-device-plugin": "codewire/kvm-device-plugin",
    "workspace": "codewire/workspace",
    "workspace-disk": "codewire/workspace-disk",
    "trustee-custody": "codewire/trustee-custody",
}

HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
INT_STR_RE = re.compile(r"^[1-9][0-9]*$")
REGISTRY_RE = re.compile(r"^[a-z0-9]+([.-][a-z0-9]+)*(:[0-9]+)?$")
RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|\+00:00)$"
)
MAX_MANIFEST_BYTES = 2 * 1024 * 1024


class ManifestError(ValueError):
    """Raised when a release manifest violates the closed schema or fails verification."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_non_json_constant(value: str) -> None:
    raise ManifestError(f"invalid JSON constant: {value}")


def _exact_keys(value: Any, expected: tuple[str, ...], where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManifestError(f"{where} must be an object")
    actual = set(value)
    expected_set = set(expected)
    missing = sorted(expected_set - actual)
    unknown = sorted(actual - expected_set)
    if missing:
        raise ManifestError(f"{where} missing field(s): {', '.join(missing)}")
    if unknown:
        raise ManifestError(f"{where} unknown field(s): {', '.join(unknown)}")
    if tuple(value) != expected:
        raise ManifestError(
            f"{where} fields must use canonical order: {', '.join(expected)}"
        )
    return value


def _require_hex(value: Any, pattern: re.Pattern[str], where: str, *, non_zero: bool = False) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ManifestError(f"{where} has invalid format: {value!r}")
    if non_zero and set(value) == {"0"}:
        raise ManifestError(f"{where} cannot be all zeroes")
    return value


def _require_positive_int(value: Any, where: str) -> int:
    if type(value) is not int or value <= 0:
        raise ManifestError(f"{where} must be a positive integer")
    return value


def _parse_json_strict(raw: bytes, where: str = "release manifest") -> Any:
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestError(f"{where} exceeds size limit ({MAX_MANIFEST_BYTES} bytes)")
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_non_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"invalid JSON in {where}: {exc}") from exc


def validate_manifest(
    value: Any,
    *,
    expected_registry: str | None = None,
    expected_source_sha: str | None = None,
    expected_scanner: str | None = None,
) -> dict[str, Any]:
    """Validate a parsed schemaVersion 2 release manifest fail-closed."""
    root = _exact_keys(value, ("schemaVersion", "source", "images"), "release manifest")
    if type(root["schemaVersion"]) is not int or root["schemaVersion"] != SCHEMA_VERSION:
        raise ManifestError(f"schemaVersion must be exactly {SCHEMA_VERSION}")

    source = _exact_keys(root["source"], ("repository", "sha", "tree", "mainCiRun"), "source")
    if source["repository"] != SOURCE_REPOSITORY:
        raise ManifestError(f"source.repository must be exactly {SOURCE_REPOSITORY}")
    source_sha = _require_hex(source["sha"], HEX40_RE, "source.sha", non_zero=True)
    _require_hex(source["tree"], HEX40_RE, "source.tree", non_zero=True)
    _require_positive_int(source["mainCiRun"], "source.mainCiRun")

    if expected_source_sha is not None and source_sha != expected_source_sha:
        raise ManifestError(
            f"source.sha {source_sha} does not match expected {expected_source_sha}"
        )

    images = root["images"]
    if not isinstance(images, dict):
        raise ManifestError("images must be an object")

    image_keys = tuple(images.keys())
    allowed_order = REQUIRED_COMPONENTS + OPTIONAL_COMPONENTS
    unknown_images = [k for k in image_keys if k not in allowed_order]
    if unknown_images:
        raise ManifestError(f"images contains unknown component(s): {', '.join(unknown_images)}")
    missing_images = [k for k in REQUIRED_COMPONENTS if k not in images]
    if missing_images:
        raise ManifestError(f"images missing required component(s): {', '.join(missing_images)}")
    expected_order = tuple(k for k in allowed_order if k in images)
    if image_keys != expected_order:
        raise ManifestError(
            f"images keys must use canonical order: {', '.join(expected_order)}"
        )

    discovered_registry: str | None = expected_registry
    if discovered_registry is not None and not REGISTRY_RE.fullmatch(discovered_registry):
        raise ManifestError(f"expected_registry is invalid: {discovered_registry!r}")

    for component in image_keys:
        entry = images[component]
        where = f"images.{component}"
        expected_fields = (
            ("repository", "digest", "inputFingerprint", "builtFromSha", "osScan", "diskMetadata")
            if component == "workspace-disk"
            else ("repository", "digest", "inputFingerprint", "builtFromSha", "osScan")
        )
        entry = _exact_keys(entry, expected_fields, where)

        repo_val = entry["repository"]
        expected_suffix = "/" + COMPONENT_REPOS[component]
        if not isinstance(repo_val, str) or not repo_val.endswith(expected_suffix):
            raise ManifestError(
                f"{where}.repository must end with {expected_suffix}, got {repo_val!r}"
            )
        reg_host = repo_val[: -len(expected_suffix)]
        if not REGISTRY_RE.fullmatch(reg_host):
            raise ManifestError(f"{where}.repository has invalid registry host: {reg_host!r}")
        if discovered_registry is None:
            discovered_registry = reg_host
        elif reg_host != discovered_registry:
            raise ManifestError(
                f"{where}.repository registry {reg_host} does not match {discovered_registry}"
            )

        _require_hex(entry["digest"], DIGEST_RE, f"{where}.digest")
        _require_hex(entry["inputFingerprint"], HEX64_RE, f"{where}.inputFingerprint")
        _require_hex(entry["builtFromSha"], HEX40_RE, f"{where}.builtFromSha", non_zero=True)

        os_scan = _exact_keys(entry["osScan"], ("status", "scanner", "dbBuilt"), f"{where}.osScan")
        if component == "workspace-disk":
            if (
                os_scan["status"] != "not-applicable"
                or os_scan["scanner"] != "none"
                or os_scan["dbBuilt"] is not None
            ):
                raise ManifestError(
                    f"{where}.osScan must be status=not-applicable, scanner=none, dbBuilt=null"
                )
        elif component == "workspace" and os_scan["status"] == "not-applicable":
            if os_scan["scanner"] != "none" or os_scan["dbBuilt"] is not None:
                raise ManifestError(
                    f"{where}.osScan with status=not-applicable must have scanner=none, dbBuilt=null"
                )
        else:
            if os_scan["status"] != "pass":
                raise ManifestError(f"{where}.osScan.status must be 'pass'")
            scanner = _require_hex(os_scan["scanner"], HEX40_RE, f"{where}.osScan.scanner")
            if expected_scanner is not None and scanner != expected_scanner:
                raise ManifestError(
                    f"{where}.osScan.scanner {scanner} does not match pinned {expected_scanner}"
                )
            db_built = os_scan["dbBuilt"]
            if not isinstance(db_built, str) or not RFC3339_UTC_RE.fullmatch(db_built):
                raise ManifestError(
                    f"{where}.osScan.dbBuilt must be an RFC3339 UTC timestamp, got {db_built!r}"
                )

    # Cross-check workspace-disk metadata against images.workspace.
    disk_entry = images["workspace-disk"]
    workspace_entry = images["workspace"]
    disk_meta = _exact_keys(
        disk_entry["diskMetadata"],
        (
            "workspaceImage",
            "verityRootHash",
            "veritySalt",
            "dmVerityRootHash",
            "dmVerityDataBlocks",
        ),
        "images.workspace-disk.diskMetadata",
    )
    expected_workspace_ref = f"{workspace_entry['repository']}@{workspace_entry['digest']}"
    if disk_meta["workspaceImage"] != expected_workspace_ref:
        raise ManifestError(
            "images.workspace-disk.diskMetadata.workspaceImage "
            f"{disk_meta['workspaceImage']!r} must equal {expected_workspace_ref!r}"
        )
    verity_root = _require_hex(disk_meta["verityRootHash"], HEX64_RE, "diskMetadata.verityRootHash")
    _require_hex(disk_meta["veritySalt"], HEX32_RE, "diskMetadata.veritySalt")
    dm_verity_root = _require_hex(
        disk_meta["dmVerityRootHash"], HEX64_RE, "diskMetadata.dmVerityRootHash"
    )
    if verity_root == dm_verity_root:
        raise ManifestError(
            "images.workspace-disk.diskMetadata.verityRootHash (image_disk_id) "
            "must not equal dmVerityRootHash (dm-verity Merkle root)"
        )
    _require_positive_int(disk_meta["dmVerityDataBlocks"], "diskMetadata.dmVerityDataBlocks")

    return root


def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Validate and serialize a schemaVersion 2 manifest in canonical order."""
    validated = validate_manifest(manifest)
    return (json.dumps(validated, indent=2) + "\n").encode("utf-8")


def build_manifest(
    *,
    source_sha: str,
    source_tree: str,
    main_ci_run: int,
    registry: str,
    components: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Assemble a canonical schemaVersion 2 manifest dict and validate it."""
    if not REGISTRY_RE.fullmatch(registry):
        raise ManifestError(f"invalid registry host: {registry!r}")
    ordered_images: dict[str, dict[str, Any]] = {}
    for name in REQUIRED_COMPONENTS + OPTIONAL_COMPONENTS:
        if name not in components:
            if name in OPTIONAL_COMPONENTS:
                continue
            raise ManifestError(f"missing required component: {name}")
        raw = components[name]
        if not isinstance(raw, dict):
            raise ManifestError(f"component {name} must be an object")
        repository = raw.get("repository") or f"{registry}/{COMPONENT_REPOS[name]}"
        os_scan_raw = raw.get("osScan")
        if name == "workspace-disk":
            os_scan = {"status": "not-applicable", "scanner": "none", "dbBuilt": None}
        else:
            if not isinstance(os_scan_raw, dict):
                raise ManifestError(f"component {name} missing osScan object")
            os_scan = {
                "status": os_scan_raw.get("status"),
                "scanner": os_scan_raw.get("scanner"),
                "dbBuilt": os_scan_raw.get("dbBuilt"),
            }
        entry: dict[str, Any] = {
            "repository": repository,
            "digest": raw.get("digest"),
            "inputFingerprint": raw.get("inputFingerprint"),
            "builtFromSha": raw.get("builtFromSha"),
            "osScan": os_scan,
        }
        if name == "workspace-disk":
            dm = raw.get("diskMetadata")
            if not isinstance(dm, dict):
                raise ManifestError("workspace-disk missing diskMetadata object")
            entry["diskMetadata"] = {
                "workspaceImage": dm.get("workspaceImage"),
                "verityRootHash": dm.get("verityRootHash"),
                "veritySalt": dm.get("veritySalt"),
                "dmVerityRootHash": dm.get("dmVerityRootHash"),
                "dmVerityDataBlocks": dm.get("dmVerityDataBlocks"),
            }
        ordered_images[name] = entry

    doc = {
        "schemaVersion": SCHEMA_VERSION,
        "source": {
            "repository": SOURCE_REPOSITORY,
            "sha": source_sha,
            "tree": source_tree,
            "mainCiRun": main_ci_run,
        },
        "images": ordered_images,
    }
    return validate_manifest(doc, expected_registry=registry, expected_source_sha=source_sha)


def build_oci_artifact(payload_bytes: bytes) -> tuple[bytes, str, str]:
    """Build the OCI 1.1 single-layer artifact manifest for payload_bytes.

    Returns `(oci_manifest_bytes, oci_manifest_digest, payload_digest)`.
    """
    payload_digest = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()
    oci_manifest = {
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "artifactType": RELEASE_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": OCI_EMPTY_CONFIG_MEDIA_TYPE,
            "digest": EMPTY_CONFIG_DIGEST,
            "size": len(EMPTY_CONFIG_BYTES),
        },
        "layers": [
            {
                "mediaType": RELEASE_MANIFEST_MEDIA_TYPE,
                "digest": payload_digest,
                "size": len(payload_bytes),
            }
        ],
    }
    oci_bytes = json.dumps(oci_manifest, separators=(",", ":")).encode("utf-8")
    oci_digest = "sha256:" + hashlib.sha256(oci_bytes).hexdigest()
    return oci_bytes, oci_digest, payload_digest


def _parse_www_authenticate(header: str) -> tuple[str, dict[str, str]]:
    parts = header.strip().split(" ", 1)
    scheme = parts[0].lower()
    params: dict[str, str] = {}
    if len(parts) == 2:
        for match in re.finditer(r'([a-zA-Z0-9_-]+)="([^"]*)"', parts[1]):
            params[match.group(1)] = match.group(2)
    return scheme, params


def _load_docker_config_auth(registry: str, docker_config: Path | None) -> tuple[str | None, str | None]:
    cfg_dir = docker_config or Path(os.environ.get("DOCKER_CONFIG", str(Path.home() / ".docker")))
    cfg_path = cfg_dir / "config.json"
    if not cfg_path.is_file():
        return None, None
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, None
    auths = data.get("auths")
    if not isinstance(auths, dict):
        return None, None
    entry = auths.get(registry) or auths.get(f"https://{registry}") or auths.get(f"http://{registry}")
    if not isinstance(entry, dict) or not isinstance(entry.get("auth"), str):
        return None, None
    try:
        decoded = base64.b64decode(entry["auth"]).decode("utf-8")
    except Exception:
        return None, None
    if ":" not in decoded:
        return None, None
    username, password = decoded.split(":", 1)
    return username, password


class OciRegistryClient:
    """Minimal stdlib OCI Distribution v2 client for pushing/fetching release manifests."""

    def __init__(
        self,
        registry: str,
        *,
        scheme: str = "https",
        username: str | None = None,
        password: str | None = None,
        timeout: int = 30,
    ) -> None:
        if not REGISTRY_RE.fullmatch(registry):
            raise ManifestError(f"invalid registry host: {registry!r}")
        if scheme not in ("http", "https"):
            raise ManifestError(f"unsupported scheme: {scheme!r}")
        self.registry = registry
        self.base_url = f"{scheme}://{registry}"
        self.username = username
        self.password = password
        self.timeout = timeout
        self._bearer_token: str | None = None

    def _basic_auth_header(self) -> str | None:
        if self.username is None or self.password is None:
            return None
        raw = f"{self.username}:{self.password}".encode("utf-8")
        return "Basic " + base64.b64encode(raw).decode("ascii")

    def _exchange_bearer(self, challenge: str) -> str:
        scheme, params = _parse_www_authenticate(challenge)
        if scheme != "bearer" or "realm" not in params:
            raise ManifestError(f"unsupported WWW-Authenticate challenge: {challenge!r}")
        realm = params["realm"]
        query_params = {k: v for k, v in params.items() if k != "realm"}
        url = realm
        if query_params:
            sep = "&" if "?" in realm else "?"
            url = f"{realm}{sep}{urllib.parse.urlencode(query_params)}"
        headers: dict[str, str] = {"Accept": "application/json"}
        basic = self._basic_auth_header()
        if basic:
            headers["Authorization"] = basic
        req = urllib.request.Request(url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        token = body.get("token") or body.get("access_token")
        if not isinstance(token, str) or not token:
            raise ManifestError("registry token endpoint returned no token")
        return token

    def _request(
        self,
        method: str,
        path_or_url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        url = (
            path_or_url
            if path_or_url.startswith(("http://", "https://"))
            else f"{self.base_url}{path_or_url}"
        )
        req_headers = dict(headers or {})
        if self._bearer_token:
            req_headers["Authorization"] = f"Bearer {self._bearer_token}"
        elif basic := self._basic_auth_header():
            req_headers["Authorization"] = basic

        for attempt in range(2):
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return resp.status, resp_headers, resp.read()
            except urllib.error.HTTPError as err:
                if err.code == 401 and attempt == 0:
                    challenge = err.headers.get("WWW-Authenticate", "")
                    if challenge.lower().startswith("bearer "):
                        self._bearer_token = self._exchange_bearer(challenge)
                        req_headers["Authorization"] = f"Bearer {self._bearer_token}"
                        continue
                resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
                body = err.read() if err.fp else b""
                return err.code, resp_headers, body
        raise ManifestError(f"registry request failed for {method} {url}")

    def upload_blob(self, repository: str, digest: str, data: bytes) -> None:
        status, _, _ = self._request("HEAD", f"/v2/{repository}/blobs/{digest}")
        if status == 200:
            return
        if status != 404:
            raise ManifestError(f"unexpected HTTP {status} checking blob {digest}")
        status, headers, body = self._request("POST", f"/v2/{repository}/blobs/uploads/", data=b"")
        if status not in (200, 201, 202):
            raise ManifestError(f"blob upload init failed (HTTP {status}): {body[:200]!r}")
        location = headers.get("location")
        if not location:
            raise ManifestError("blob upload init response missing Location header")
        upload_url = urllib.parse.urljoin(self.base_url, location)
        sep = "&" if "?" in upload_url else "?"
        put_url = f"{upload_url}{sep}digest={urllib.parse.quote(digest, safe=':')}"
        status, _, body = self._request(
            "PUT",
            put_url,
            data=data,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(data)),
            },
        )
        if status not in (200, 201):
            raise ManifestError(f"blob upload PUT failed (HTTP {status}): {body[:200]!r}")

    def put_manifest(
        self, repository: str, reference: str, manifest_bytes: bytes, expected_digest: str
    ) -> str:
        status, headers, body = self._request(
            "PUT",
            f"/v2/{repository}/manifests/{reference}",
            data=manifest_bytes,
            headers={"Content-Type": OCI_MANIFEST_MEDIA_TYPE},
        )
        if status not in (200, 201):
            raise ManifestError(
                f"manifest PUT {repository}:{reference} failed (HTTP {status}): {body[:200]!r}"
            )
        returned_digest = headers.get("docker-content-digest")
        if returned_digest != expected_digest:
            raise ManifestError(
                f"registry returned Docker-Content-Digest {returned_digest!r}, "
                f"expected {expected_digest!r}"
            )
        return returned_digest

    def push_release_manifest(
        self, repository: str, source_sha: str, payload_bytes: bytes
    ) -> str:
        """Push OCI 1.1 release-manifest by digest, then tag `<source_sha>`."""
        oci_bytes, oci_digest, payload_digest = build_oci_artifact(payload_bytes)
        self.upload_blob(repository, EMPTY_CONFIG_DIGEST, EMPTY_CONFIG_BYTES)
        self.upload_blob(repository, payload_digest, payload_bytes)
        # Push by digest first, then tag <source_sha> after digest verification.
        self.put_manifest(repository, oci_digest, oci_bytes, oci_digest)
        self.put_manifest(repository, source_sha, oci_bytes, oci_digest)
        return oci_digest

    def fetch_release_manifest(
        self, repository: str, reference: str
    ) -> tuple[str, dict[str, Any], bytes]:
        """Fetch and fail-closed verify OCI 1.1 release-manifest by digest or tag."""
        status, headers, oci_bytes = self._request(
            "GET",
            f"/v2/{repository}/manifests/{reference}",
            headers={"Accept": OCI_MANIFEST_MEDIA_TYPE},
        )
        if status != 200:
            raise ManifestError(
                f"failed to fetch {repository}:{reference} (HTTP {status}): {oci_bytes[:200]!r}"
            )
        computed_digest = "sha256:" + hashlib.sha256(oci_bytes).hexdigest()
        header_digest = headers.get("docker-content-digest")
        if header_digest != computed_digest:
            raise ManifestError(
                f"Docker-Content-Digest {header_digest!r} does not match body {computed_digest!r}"
            )
        if reference.startswith("sha256:") and computed_digest != reference:
            raise ManifestError(
                f"fetched manifest digest {computed_digest} does not match requested {reference}"
            )
        oci_doc = _parse_json_strict(oci_bytes, "OCI artifact manifest")
        if not isinstance(oci_doc, dict):
            raise ManifestError("OCI artifact manifest must be a JSON object")
        if oci_doc.get("artifactType") != RELEASE_MANIFEST_MEDIA_TYPE:
            raise ManifestError(
                f"unexpected OCI artifactType: {oci_doc.get('artifactType')!r}"
            )
        config = oci_doc.get("config")
        if (
            not isinstance(config, dict)
            or config.get("mediaType") != OCI_EMPTY_CONFIG_MEDIA_TYPE
            or config.get("digest") != EMPTY_CONFIG_DIGEST
        ):
            raise ManifestError("OCI artifact manifest has invalid empty config descriptor")
        layers = oci_doc.get("layers")
        if not isinstance(layers, list) or len(layers) != 1 or not isinstance(layers[0], dict):
            raise ManifestError("OCI artifact manifest must have exactly one layer")
        layer = layers[0]
        if layer.get("mediaType") != RELEASE_MANIFEST_MEDIA_TYPE:
            raise ManifestError(f"unexpected OCI layer mediaType: {layer.get('mediaType')!r}")
        layer_digest = layer.get("digest")
        layer_size = layer.get("size")
        if not isinstance(layer_digest, str) or not DIGEST_RE.fullmatch(layer_digest):
            raise ManifestError(f"invalid OCI layer digest: {layer_digest!r}")
        if type(layer_size) is not int or layer_size <= 0:
            raise ManifestError(f"invalid OCI layer size: {layer_size!r}")

        status, _, payload_bytes = self._request("GET", f"/v2/{repository}/blobs/{layer_digest}")
        if status != 200:
            raise ManifestError(
                f"failed to fetch release-manifest layer {layer_digest} (HTTP {status})"
            )
        if len(payload_bytes) != layer_size:
            raise ManifestError(
                f"release-manifest layer size {len(payload_bytes)} != declared {layer_size}"
            )
        actual_layer_digest = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()
        if actual_layer_digest != layer_digest:
            raise ManifestError(
                f"release-manifest layer digest {actual_layer_digest} != declared {layer_digest}"
            )
        parsed = _parse_json_strict(payload_bytes, "release manifest payload")
        validated = validate_manifest(parsed, expected_registry=self.registry)
        return computed_digest, validated, payload_bytes

    def _fetch_verified_manifest(self, repository: str, digest: str) -> dict[str, Any]:
        if not DIGEST_RE.fullmatch(digest):
            raise ManifestError(f"manifest digest must be sha256:<64-hex>, got {digest!r}")
        status, headers, raw = self._request(
            "GET",
            f"/v2/{repository}/manifests/{digest}",
            headers={"Accept": OCI_IMAGE_ACCEPT},
        )
        if status != 200:
            raise ManifestError(
                f"failed to fetch {repository}@{digest} (HTTP {status}): {raw[:200]!r}"
            )
        computed_digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if computed_digest != digest:
            raise ManifestError(
                f"fetched manifest digest {computed_digest} does not match requested {digest}"
            )
        header_digest = headers.get("docker-content-digest")
        if header_digest is not None and header_digest != computed_digest:
            raise ManifestError(
                f"Docker-Content-Digest {header_digest!r} does not match body {computed_digest!r}"
            )
        parsed = _parse_json_strict(raw, f"OCI manifest {repository}@{digest}")
        if not isinstance(parsed, dict):
            raise ManifestError(f"OCI manifest {repository}@{digest} must be a JSON object")
        return parsed

    def _fetch_verified_blob(
        self, repository: str, digest: str, *, expected_size: int | None = None
    ) -> bytes:
        if not DIGEST_RE.fullmatch(digest):
            raise ManifestError(f"blob digest must be sha256:<64-hex>, got {digest!r}")
        if expected_size is not None:
            if type(expected_size) is not int or expected_size <= 0:
                raise ManifestError(f"invalid OCI blob size for {digest}: {expected_size!r}")
            if expected_size > MAX_MANIFEST_BYTES:
                raise ManifestError(
                    f"OCI blob {digest} size {expected_size} exceeds limit ({MAX_MANIFEST_BYTES} bytes)"
                )
        status, _, raw = self._request("GET", f"/v2/{repository}/blobs/{digest}")
        if status != 200:
            raise ManifestError(
                f"failed to fetch blob {repository}@{digest} (HTTP {status}): {raw[:200]!r}"
            )
        if len(raw) > MAX_MANIFEST_BYTES:
            raise ManifestError(
                f"OCI blob {digest} exceeds limit ({MAX_MANIFEST_BYTES} bytes)"
            )
        if expected_size is not None and len(raw) != expected_size:
            raise ManifestError(
                f"OCI blob {digest} size {len(raw)} != declared {expected_size}"
            )
        actual_digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if actual_digest != digest:
            raise ManifestError(
                f"OCI blob {digest} digest {actual_digest} != declared {digest}"
            )
        return raw

    def fetch_workspace_manifest_sha256(
        self, repository: str, digest: str, *, architecture: str = "amd64"
    ) -> str:
        """Resolve the runnable linux/<architecture> manifest sha256 hex for a workspace image."""
        if architecture not in SETUP_ARCHITECTURE_BYTES:
            raise ManifestError(f"unsupported workspace-disk architecture: {architecture!r}")
        top_doc = self._fetch_verified_manifest(repository, digest)
        manifests = top_doc.get("manifests")
        if isinstance(manifests, list):
            for entry in manifests:
                if not isinstance(entry, dict):
                    continue
                ann = entry.get("annotations")
                if (
                    isinstance(ann, dict)
                    and ann.get("vnd.docker.reference.type") == "attestation-manifest"
                ):
                    continue
                platform = entry.get("platform")
                if (
                    isinstance(platform, dict)
                    and platform.get("os") == "linux"
                    and platform.get("architecture") == architecture
                ):
                    child_digest = entry.get("digest")
                    if not isinstance(child_digest, str) or not DIGEST_RE.fullmatch(child_digest):
                        raise ManifestError(
                            f"OCI index {repository}@{digest} has invalid linux/{architecture} "
                            f"child manifest digest: {child_digest!r}"
                        )
                    return child_digest.removeprefix("sha256:")
            raise ManifestError(
                f"OCI index {repository}@{digest} contains no runnable linux/{architecture} manifest"
            )
        return digest.removeprefix("sha256:")

    def fetch_workspace_disk_metadata(
        self,
        repository: str,
        digest: str,
        *,
        workspace_repository: str | None = None,
        workspace_digest: str | None = None,
        architecture: str = "amd64",
    ) -> dict[str, Any]:
        """Extract dm-verity metadata from a workspace-disk OCI index/manifest/config.

        Verifies sha256 digest integrity of every fetched manifest and config blob
        without pulling the multi-GiB disk layer. When ``workspace_digest`` is
        given, also derives the deterministic ``image_disk_id`` from the verified
        ``linux/<architecture>`` workspace manifest digest (matching
        ``codewire_vmm_guest_probe::image_disk::image_disk_id``).
        """
        top_doc = self._fetch_verified_manifest(repository, digest)
        sources: list[tuple[str, dict[str, Any]]] = []

        manifests = top_doc.get("manifests")
        if isinstance(manifests, list):
            top_meta = _extract_verity_mapping(top_doc.get("annotations"), "OCI index annotations")
            if top_meta is not None:
                sources.append(("OCI index annotations", top_meta))

            runnable: list[dict[str, Any]] = []
            for entry in manifests:
                if not isinstance(entry, dict):
                    continue
                ann = entry.get("annotations")
                if isinstance(ann, dict) and ann.get("vnd.docker.reference.type") == "attestation-manifest":
                    continue
                platform = entry.get("platform")
                if isinstance(platform, dict) and platform.get("os") == "unknown":
                    continue
                runnable.append(entry)
            if not runnable:
                raise ManifestError(
                    f"OCI index {repository}@{digest} contains no runnable image manifest"
                )
            chosen = next(
                (
                    e
                    for e in runnable
                    if isinstance(e.get("platform"), dict)
                    and e["platform"].get("os") == "linux"
                    and e["platform"].get("architecture") == architecture
                ),
                runnable[0],
            )
            child_digest = chosen.get("digest")
            if not isinstance(child_digest, str) or not DIGEST_RE.fullmatch(child_digest):
                raise ManifestError(
                    f"OCI index {repository}@{digest} has invalid child manifest digest: {child_digest!r}"
                )
            image_manifest = self._fetch_verified_manifest(repository, child_digest)
            child_meta = _extract_verity_mapping(
                image_manifest.get("annotations"), "image manifest annotations"
            )
            if child_meta is not None:
                sources.append(("image manifest annotations", child_meta))
        else:
            top_meta = _extract_verity_mapping(
                top_doc.get("annotations"), "image manifest annotations"
            )
            if top_meta is not None:
                sources.append(("image manifest annotations", top_meta))
            image_manifest = top_doc

        config_desc = image_manifest.get("config")
        if not isinstance(config_desc, dict):
            raise ManifestError(f"OCI manifest {repository}@{digest} is missing config descriptor")
        config_digest = config_desc.get("digest")
        config_size = config_desc.get("size")
        if not isinstance(config_digest, str) or not DIGEST_RE.fullmatch(config_digest):
            raise ManifestError(
                f"OCI manifest {repository}@{digest} has invalid config digest: {config_digest!r}"
            )
        config_bytes = self._fetch_verified_blob(
            repository, config_digest, expected_size=config_size
        )
        config_doc = _parse_json_strict(config_bytes, f"OCI config {repository}@{config_digest}")
        if not isinstance(config_doc, dict):
            raise ManifestError(f"OCI config {repository}@{config_digest} must be a JSON object")
        inner_config = config_doc.get("config")
        labels = inner_config.get("Labels") if isinstance(inner_config, dict) else None
        config_meta = _extract_verity_mapping(labels, "image config labels")
        if config_meta is not None:
            sources.append(("image config labels", config_meta))

        if not sources:
            raise ManifestError(
                f"{repository}@{digest} is missing workspace-disk dm-verity metadata "
                f"in OCI annotations and image config labels"
            )
        first_where, first_meta = sources[0]
        for other_where, other_meta in sources[1:]:
            if other_meta != first_meta:
                raise ManifestError(
                    f"{repository}@{digest} dm-verity metadata mismatch between "
                    f"{first_where} and {other_where}"
                )
        result = dict(first_meta)
        if workspace_digest is not None:
            ws_repo = workspace_repository or COMPONENT_REPOS["workspace"]
            manifest_sha256 = self.fetch_workspace_manifest_sha256(
                ws_repo, workspace_digest, architecture=architecture
            )
            result["image_disk_id"] = derive_image_disk_id(
                manifest_sha256, architecture=architecture
            )
        return result


def verify_manifest_cosign_signature(
    ref: str,
    *,
    source_sha: str,
    main_ci_run: int,
    public_key: Path,
    cosign_bin: str = "cosign",
    env: dict[str, str] | None = None,
) -> None:
    """Verify the Cosign signature on release-manifest@<digest> fail-closed."""
    if not public_key.is_file() or public_key.is_symlink():
        raise ManifestError(f"public key is missing or a symlink: {public_key}")
    run_env = os.environ.copy() if env is None else env.copy()
    run_env.pop("BAO_ADDR", None)
    run_env.pop("BAO_TOKEN", None)
    run_env.setdefault("GOMAXPROCS", "2")

    cmd = [
        cosign_bin,
        "verify",
        "--key",
        str(public_key),
        "--insecure-ignore-tlog",
        "--new-bundle-format=true",
        "--annotations",
        "dev.codewire.image-family=release-manifest",
        "--annotations",
        f"dev.codewire.source-sha={source_sha}",
        "--annotations",
        "dev.codewire.verified=main-ci",
        "--annotations",
        f"dev.codewire.main-ci-run={main_ci_run}",
        "--output",
        "json",
        ref,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=run_env, check=False)
    if proc.returncode != 0:
        raise ManifestError(
            f"release-manifest Cosign signature verification failed for {ref}: "
            f"{(proc.stderr or proc.stdout).strip()[:300]}"
        )
    try:
        entries = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"Cosign returned invalid JSON for {ref}: {exc}") from exc
    if not isinstance(entries, list) or not entries:
        raise ManifestError(f"Cosign returned no verified signatures for {ref}")
    matched = False
    for entry in entries:
        optional = entry.get("optional") if isinstance(entry, dict) else None
        if not isinstance(optional, dict):
            continue
        if (
            optional.get("dev.codewire.image-family") == "release-manifest"
            and optional.get("dev.codewire.source-sha") == source_sha
            and optional.get("dev.codewire.verified") == "main-ci"
            and str(optional.get("dev.codewire.main-ci-run")) == str(main_ci_run)
        ):
            matched = True
            break
    if not matched:
        raise ManifestError(
            f"release-manifest Cosign signature for {ref} is missing required annotations"
        )


def _load_sibling_module(name: str, filename: str):
    path = Path(__file__).resolve().parent / filename
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ManifestError(f"cannot load helper module {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def verify_all_components(
    manifest: dict[str, Any],
    *,
    registry: str,
    runtime_public_key: Path,
    support_public_key: Path | None,
    repo: Path | None,
    expected_scanner: str,
    verify_signatures: bool,
    cosign_bin: str = "cosign",
    git_bin: str = "git",
) -> None:
    """Verify input fingerprints, git ancestry, and component Cosign + OS-scan attestations."""
    source_sha = manifest["source"]["sha"]

    if repo is not None:
        fp_mod = _load_sibling_module("codewire_ci_component_fp", "component-fingerprint.py")
        reuse_mod = _load_sibling_module("codewire_ci_verify_fp_reuse", "verify-fp-reuse.py")
        try:
            fp_mod.verify_manifest_fingerprints(repo, manifest, commit=source_sha)
        except fp_mod.FingerprintError as exc:
            raise ManifestError(str(exc)) from exc

        for component, entry in manifest["images"].items():
            built_from = entry["builtFromSha"]
            matched, _, err = reuse_mod.verify_ancestor(
                repo,
                [built_from],
                source_sha,
                family=component,
                fingerprint=entry["inputFingerprint"],
                git_bin=git_bin,
            )
            if matched is None:
                raise ManifestError(
                    f"images.{component}.builtFromSha {built_from} failed lineage check for "
                    f"{source_sha}: {err}"
                )

    if verify_signatures:
        reuse_mod = _load_sibling_module("codewire_ci_verify_fp_reuse", "verify-fp-reuse.py")
        for component, entry in manifest["images"].items():
            key = support_public_key if component == "workspace" and support_public_key else runtime_public_key
            res = reuse_mod.check_fp_reuse(
                family=component,
                fingerprint=entry["inputFingerprint"],
                head_sha=source_sha,
                public_key=key,
                registry=registry,
                repo=repo or ROOT,
                expected_scanner=expected_scanner,
                digest_override=entry["digest"],
                cosign_bin=cosign_bin,
                git_bin=git_bin,
            )
            if not res["reusable"]:
                raise ManifestError(
                    f"component {component} failed verification: {res['reason']} ({res['detail']})"
                )
            if res["builtFromSha"] != entry["builtFromSha"]:
                raise ManifestError(
                    f"component {component} signed source {res['builtFromSha']} "
                    f"!= manifest builtFromSha {entry['builtFromSha']}"
                )


def derive_image_disk_id(manifest_sha256: str, *, architecture: str = "amd64") -> str:
    """Derive the deterministic 64-hex image_disk_id matching codewire-vmm-guest-probe."""
    arch_byte = SETUP_ARCHITECTURE_BYTES.get(architecture)
    if arch_byte is None:
        raise ManifestError(f"unsupported workspace-disk architecture: {architecture!r}")
    if not HEX64_RE.fullmatch(manifest_sha256):
        raise ManifestError(
            f"workspace manifest sha256 must be 64 lowercase hex, got {manifest_sha256!r}"
        )
    digest = hashlib.sha256()
    digest.update(IMAGE_DISK_DOMAIN)
    digest.update(struct.pack("<I", IMAGE_DISK_FORMAT_VERSION))
    digest.update(bytes([arch_byte]))
    digest.update(bytes.fromhex(manifest_sha256))
    return digest.hexdigest()


def _extract_verity_mapping(mapping: Any, where: str) -> dict[str, Any] | None:
    """Validate and extract workspace-disk dm-verity fields from an annotation/label dict."""
    if not isinstance(mapping, dict):
        return None
    keys = (
        WORKSPACE_DISK_VERITY_ROOT_HASH_KEY,
        WORKSPACE_DISK_VERITY_SALT_KEY,
        WORKSPACE_DISK_VERITY_DATA_BLOCKS_KEY,
    )
    present = [k for k in keys if k in mapping and mapping[k] not in (None, "")]
    if not present:
        return None
    missing = [k for k in keys if k not in present]
    if missing:
        raise ManifestError(
            f"{where} has incomplete workspace-disk verity metadata; missing: {', '.join(missing)}"
        )
    root_hash = _require_hex(
        mapping[WORKSPACE_DISK_VERITY_ROOT_HASH_KEY],
        HEX64_RE,
        f"{where}.{WORKSPACE_DISK_VERITY_ROOT_HASH_KEY}",
    )
    salt = _require_hex(
        mapping[WORKSPACE_DISK_VERITY_SALT_KEY],
        HEX32_RE,
        f"{where}.{WORKSPACE_DISK_VERITY_SALT_KEY}",
    )
    blocks_raw = mapping[WORKSPACE_DISK_VERITY_DATA_BLOCKS_KEY]
    if not isinstance(blocks_raw, str) or INT_STR_RE.fullmatch(blocks_raw) is None:
        raise ManifestError(
            f"{where}.{WORKSPACE_DISK_VERITY_DATA_BLOCKS_KEY} must be a positive integer string, "
            f"got {blocks_raw!r}"
        )
    data_blocks = int(blocks_raw)
    if data_blocks < 2:
        raise ManifestError(
            f"{where}.{WORKSPACE_DISK_VERITY_DATA_BLOCKS_KEY} must be >= 2, got {data_blocks}"
        )
    return {
        "verity_root_hash": root_hash,
        "verity_salt": salt,
        "verity_data_blocks": data_blocks,
    }


def _client_from_args(args: argparse.Namespace) -> OciRegistryClient:
    registry = args.registry or os.environ.get("CODEWIRE_IMAGE_REGISTRY", "")
    scheme = getattr(args, "scheme", None) or os.environ.get("CODEWIRE_REGISTRY_SCHEME", "https")
    username = getattr(args, "username", None)
    password = getattr(args, "password", None)
    if username is None and password is None:
        docker_cfg = Path(args.docker_config) if getattr(args, "docker_config", None) else None
        username, password = _load_docker_config_auth(registry, docker_cfg)
    return OciRegistryClient(registry, scheme=scheme, username=username, password=password)


def cmd_generate(args: argparse.Namespace) -> int:
    components = _parse_json_strict(args.components_json.read_bytes(), "components JSON")
    if not isinstance(components, dict):
        raise ManifestError("--components-json must contain a JSON object")
    registry = args.registry or os.environ.get("CODEWIRE_IMAGE_REGISTRY", "")
    manifest = build_manifest(
        source_sha=args.source_sha,
        source_tree=args.source_tree,
        main_ci_run=args.main_ci_run,
        registry=registry,
        components=components,
    )
    rendered = canonical_manifest_bytes(manifest)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(rendered)
    else:
        sys.stdout.buffer.write(rendered)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    raw = args.manifest.read_bytes()
    parsed = _parse_json_strict(raw, str(args.manifest))
    validated = validate_manifest(
        parsed,
        expected_registry=args.expected_registry,
        expected_source_sha=args.expected_source_sha,
        expected_scanner=args.expected_scanner,
    )
    if args.repo is not None:
        fp_mod = _load_sibling_module("codewire_ci_component_fp", "component-fingerprint.py")
        try:
            fp_mod.verify_manifest_fingerprints(args.repo, validated)
        except fp_mod.FingerprintError as exc:
            raise ManifestError(str(exc)) from exc
    print(
        f"Valid release-manifest schemaVersion={validated['schemaVersion']} "
        f"source={validated['source']['sha']} components={len(validated['images'])}"
    )
    return 0


def cmd_publish(args: argparse.Namespace) -> int:
    raw = args.manifest.read_bytes()
    parsed = _parse_json_strict(raw, str(args.manifest))
    registry = args.registry or os.environ.get("CODEWIRE_IMAGE_REGISTRY", "")
    validated = validate_manifest(
        parsed,
        expected_registry=registry,
        expected_scanner=args.expected_scanner,
    )
    source_sha = validated["source"]["sha"]
    main_ci_run = validated["source"]["mainCiRun"]

    if args.repo is not None:
        fp_mod = _load_sibling_module("codewire_ci_component_fp", "component-fingerprint.py")
        try:
            fp_mod.verify_manifest_fingerprints(args.repo, validated, commit=source_sha)
        except fp_mod.FingerprintError as exc:
            raise ManifestError(str(exc)) from exc

    canonical_bytes = canonical_manifest_bytes(validated)
    client = _client_from_args(args)
    oci_digest = client.push_release_manifest(
        "codewire/release-manifest", source_sha, canonical_bytes
    )
    manifest_ref = f"{registry}/codewire/release-manifest@{oci_digest}"

    if not args.skip_sign:
        if not args.public_key:
            raise ManifestError("--public-key is required unless --skip-sign is set")
        signer = args.signer or str(ROOT / "scripts/ci/images/sign-runtime-image-set.sh")
        sign_env = os.environ.copy()
        sign_env["CODEWIRE_MAIN_CI_RUN"] = str(main_ci_run)
        sign_env["CODEWIRE_IMAGE_REGISTRY"] = registry
        proc = subprocess.run(
            [signer, "--release-manifest", manifest_ref, str(args.public_key)],
            env=sign_env,
            check=False,
        )
        if proc.returncode != 0:
            raise ManifestError(f"Cosign signing failed for {manifest_ref} (exit {proc.returncode})")

    result = {
        "manifestDigest": oci_digest,
        "manifestRef": manifest_ref,
        "tagRef": f"{registry}/codewire/release-manifest:{source_sha}",
        "sourceSha": source_sha,
    }
    if args.github_output and (gh_out := os.environ.get("GITHUB_OUTPUT")):
        with Path(gh_out).open("a", encoding="utf-8") as handle:
            handle.write(f"manifest_digest={oci_digest}\n")
            handle.write(f"manifest_ref={manifest_ref}\n")
    print(json.dumps(result, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    registry = args.registry or os.environ.get("CODEWIRE_IMAGE_REGISTRY", "")
    if args.manifest_file is not None:
        raw = args.manifest_file.read_bytes()
        parsed = _parse_json_strict(raw, str(args.manifest_file))
        manifest = validate_manifest(
            parsed,
            expected_registry=registry or None,
            expected_source_sha=args.expected_source_sha,
            expected_scanner=args.expected_scanner if args.require_os_scan else None,
        )
        _, oci_digest, _ = build_oci_artifact(canonical_manifest_bytes(manifest))
        manifest_digest = args.manifest_digest or oci_digest
        if not registry:
            repo_val = manifest["images"]["dashboard"]["repository"]
            registry = repo_val[: -len("/codewire/dashboard")]
    else:
        if not args.reference:
            raise ManifestError("either --manifest-file or --reference is required")
        client = _client_from_args(args)
        manifest_digest, manifest, _ = client.fetch_release_manifest(
            "codewire/release-manifest", args.reference
        )
        validate_manifest(
            manifest,
            expected_registry=registry,
            expected_source_sha=args.expected_source_sha,
            expected_scanner=args.expected_scanner if args.require_os_scan else None,
        )

    manifest_ref = f"{registry}/codewire/release-manifest@{manifest_digest}"
    cosign_bin = os.environ.get("CODEWIRE_COSIGN_BIN", "cosign")
    git_bin = os.environ.get("GIT_BIN", "git")

    if not args.skip_manifest_signature:
        if not args.public_key:
            raise ManifestError("--public-key is required for manifest signature verification")
        verify_manifest_cosign_signature(
            manifest_ref,
            source_sha=manifest["source"]["sha"],
            main_ci_run=manifest["source"]["mainCiRun"],
            public_key=args.public_key,
            cosign_bin=cosign_bin,
        )

    verify_all_components(
        manifest,
        registry=registry,
        runtime_public_key=args.public_key or Path("/dev/null"),
        support_public_key=args.support_public_key,
        repo=args.repo,
        expected_scanner=args.expected_scanner,
        verify_signatures=args.verify_components,
        cosign_bin=cosign_bin,
        git_bin=git_bin,
    )

    print(
        json.dumps(
            {
                "verified": True,
                "manifestDigest": manifest_digest,
                "manifestRef": manifest_ref,
                "sourceSha": manifest["source"]["sha"],
                "components": len(manifest["images"]),
            },
            indent=2,
        )
    )
    return 0


def cmd_disk_metadata(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    meta = client.fetch_workspace_disk_metadata(
        args.repository,
        args.digest,
        workspace_repository=args.workspace_repository,
        workspace_digest=args.workspace_digest,
        architecture=args.architecture,
    )
    print(json.dumps(meta, indent=2))
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate and validate a schemaVersion 2 manifest")
    gen.add_argument("--source-sha", required=True)
    gen.add_argument("--source-tree", required=True)
    gen.add_argument("--main-ci-run", type=int, required=True)
    gen.add_argument("--registry", default="")
    gen.add_argument("--components-json", type=Path, required=True)
    gen.add_argument("--output", type=Path, default=None)

    val = sub.add_parser("validate", help="Validate a local release-manifest JSON file")
    val.add_argument("--manifest", type=Path, required=True)
    val.add_argument("--expected-registry", default=None)
    val.add_argument("--expected-source-sha", default=None)
    val.add_argument("--expected-scanner", default=None)
    val.add_argument("--repo", type=Path, default=None)

    pub = sub.add_parser("publish", help="Push OCI 1.1 release-manifest and Cosign-sign it")
    pub.add_argument("--manifest", type=Path, required=True)
    pub.add_argument("--registry", default="")
    pub.add_argument("--scheme", default=None)
    pub.add_argument("--docker-config", default=None)
    pub.add_argument("--public-key", type=Path, default=None)
    pub.add_argument("--signer", default=None)
    pub.add_argument("--expected-scanner", default=EXPECTED_OS_SCAN_SUPPLYCHAIN)
    pub.add_argument("--repo", type=Path, default=None)
    pub.add_argument("--skip-sign", action="store_true")
    pub.add_argument("--github-output", action="store_true")

    ver = sub.add_parser("verify", help="Fail-closed verification of a release-manifest")
    ver.add_argument("--registry", default="")
    ver.add_argument("--scheme", default=None)
    ver.add_argument("--docker-config", default=None)
    ver.add_argument("--reference", default=None, help="Tag (<source_sha>) or digest (sha256:...)")
    ver.add_argument("--manifest-file", type=Path, default=None)
    ver.add_argument("--manifest-digest", default=None)
    ver.add_argument("--expected-source-sha", default=None)
    ver.add_argument("--expected-scanner", default=EXPECTED_OS_SCAN_SUPPLYCHAIN)
    ver.add_argument("--public-key", type=Path, default=None)
    ver.add_argument("--support-public-key", type=Path, default=None)
    ver.add_argument("--repo", type=Path, default=None)
    ver.add_argument("--require-os-scan", action="store_true")
    ver.add_argument("--verify-components", action="store_true")
    ver.add_argument("--skip-manifest-signature", action="store_true")

    disk = sub.add_parser(
        "disk-metadata",
        help="Extract verified workspace-disk dm-verity metadata from OCI manifest/config",
    )
    disk.add_argument("--registry", default="")
    disk.add_argument("--scheme", default=None)
    disk.add_argument("--docker-config", default=None)
    disk.add_argument("--repository", default=COMPONENT_REPOS["workspace-disk"])
    disk.add_argument("--digest", required=True, help="Immutable sha256:<64-hex> digest")
    disk.add_argument("--workspace-repository", default=COMPONENT_REPOS["workspace"])
    disk.add_argument(
        "--workspace-digest",
        default=None,
        help="Immutable sha256:<64-hex> digest of the paired workspace image to derive image_disk_id",
    )
    disk.add_argument(
        "--architecture",
        default="amd64",
        choices=tuple(SETUP_ARCHITECTURE_BYTES),
        help="Target workspace-disk architecture (default: amd64)",
    )

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        if args.command == "generate":
            return cmd_generate(args)
        if args.command == "validate":
            return cmd_validate(args)
        if args.command == "publish":
            return cmd_publish(args)
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "disk-metadata":
            return cmd_disk_metadata(args)
        raise ManifestError(f"unknown command: {args.command}")
    except (ManifestError, OSError) as exc:
        print(f"publish-release-manifest: ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
