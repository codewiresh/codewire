#!/usr/bin/env python3
"""Fail-closed validator for a schemaVersion 2 Dev release record (codewire#8904).

Verifies that a Dev `environments/dev/release.json` record represents a complete,
Cosign-manifest-backed, OS-scanned atomic runtime bundle for the exact candidate
`codewire/codewire` commit SHA (and optional tree SHA). Used by
`check-release-readiness.sh` so release cuts do not block on stale bot pin PRs
in `codewire/codewire` when the atomic verified runtime bundle is present in
Dev's release record.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION_V2 = 2
SOURCE_REPOSITORY = "codewire/codewire"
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
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REGISTRY_RE = re.compile(r"[a-z0-9]+([.-][a-z0-9]+)*(:[0-9]+)?")
RFC3339_UTC = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|\+00:00)"
)


class BundleError(ValueError):
    """A Dev release record failed atomic v2 bundle validation."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise BundleError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def _reject_constant(value: str) -> None:
    raise BundleError(f"invalid JSON constant: {value}")


def _exact_keys(value: Any, expected: tuple[str, ...], where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BundleError(f"{where} must be an object")
    actual = set(value)
    expected_set = set(expected)
    missing = sorted(expected_set - actual)
    unknown = sorted(actual - expected_set)
    if missing:
        raise BundleError(f"{where} missing field(s): {', '.join(missing)}")
    if unknown:
        raise BundleError(f"{where} unknown field(s): {', '.join(unknown)}")
    return value


def _require_hex(
    value: Any, pattern: re.Pattern[str], where: str, *, non_zero: bool = False
) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise BundleError(f"{where} has invalid format")
    if non_zero and set(value) == {"0"}:
        raise BundleError(f"{where} cannot be all-zero")
    return value


def _require_positive_int(value: Any, where: str) -> int:
    if type(value) is not int or value <= 0:
        raise BundleError(f"{where} must be a positive integer")
    return value


def validate_atomic_bundle(
    doc: Any,
    *,
    expected_commit: str,
    expected_tree: str | None = None,
    expected_registry: str | None = None,
) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise BundleError("release record must be a JSON object")
    if type(doc.get("schemaVersion")) is not int or doc["schemaVersion"] != SCHEMA_VERSION_V2:
        raise BundleError(
            f"schemaVersion must be {SCHEMA_VERSION_V2} (got {doc.get('schemaVersion')!r})"
        )
    root = _exact_keys(
        doc, ("schemaVersion", "manifestDigest", "source", "images"), "release record"
    )
    manifest_digest = root["manifestDigest"]
    if not isinstance(manifest_digest, str) or DIGEST.fullmatch(manifest_digest) is None:
        raise BundleError("manifestDigest must be a lowercase sha256 digest")

    source = _exact_keys(root["source"], ("repository", "sha", "tree", "mainCiRun"), "source")
    if source["repository"] != SOURCE_REPOSITORY:
        raise BundleError(f"source.repository must be {SOURCE_REPOSITORY}")
    sha = _require_hex(source["sha"], HEX40, "source.sha", non_zero=True)
    if sha != expected_commit:
        raise BundleError(f"source.sha {sha} does not match candidate {expected_commit}")
    tree = _require_hex(source["tree"], HEX40, "source.tree", non_zero=True)
    if expected_tree is not None and tree != expected_tree:
        raise BundleError(f"source.tree {tree} does not match candidate tree {expected_tree}")
    _require_positive_int(source["mainCiRun"], "source.mainCiRun")

    images = root["images"]
    if not isinstance(images, dict):
        raise BundleError("images must be an object")
    allowed = set(REQUIRED_COMPONENTS) | set(OPTIONAL_COMPONENTS)
    unknown = sorted(set(images) - allowed)
    missing = [c for c in REQUIRED_COMPONENTS if c not in images]
    if unknown:
        raise BundleError(f"images has unknown component(s): {', '.join(unknown)}")
    if missing:
        raise BundleError(f"images missing required component(s): {', '.join(missing)}")

    discovered_registry: str | None = expected_registry
    if discovered_registry is not None and REGISTRY_RE.fullmatch(discovered_registry) is None:
        raise BundleError(f"expected registry is invalid: {discovered_registry!r}")

    for component, raw_entry in images.items():
        where = f"images.{component}"
        fields = (
            ("repository", "digest", "inputFingerprint", "builtFromSha", "osScan", "diskMetadata")
            if component == "workspace-disk"
            else ("repository", "digest", "inputFingerprint", "builtFromSha", "osScan")
        )
        entry = _exact_keys(raw_entry, fields, where)
        repo_val = entry["repository"]
        expected_suffix = "/" + COMPONENT_REPOS[component]
        if not isinstance(repo_val, str) or not repo_val.endswith(expected_suffix):
            raise BundleError(f"{where}.repository must end with {expected_suffix}")
        reg_host = repo_val[: -len(expected_suffix)]
        if REGISTRY_RE.fullmatch(reg_host) is None:
            raise BundleError(f"{where}.repository has invalid registry host")
        if reg_host == "ghcr.io":
            raise BundleError(f"{where}.repository cannot use public mirror ghcr.io")
        if discovered_registry is None:
            discovered_registry = reg_host
        elif reg_host != discovered_registry:
            raise BundleError(f"{where}.repository must use registry {discovered_registry}")
        digest = entry["digest"]
        if not isinstance(digest, str) or DIGEST.fullmatch(digest) is None:
            raise BundleError(f"{where}.digest must be a lowercase sha256 digest")
        _require_hex(entry["inputFingerprint"], HEX64, f"{where}.inputFingerprint")
        _require_hex(entry["builtFromSha"], HEX40, f"{where}.builtFromSha", non_zero=True)

        os_scan = _exact_keys(entry["osScan"], ("status", "scanner", "dbBuilt"), f"{where}.osScan")
        if component == "workspace-disk":
            if (
                os_scan["status"] != "not-applicable"
                or os_scan["scanner"] != "none"
                or os_scan["dbBuilt"] is not None
            ):
                raise BundleError(
                    f"{where}.osScan must be status=not-applicable, scanner=none, dbBuilt=null"
                )
        elif component == "workspace" and os_scan["status"] == "not-applicable":
            if os_scan["scanner"] != "none" or os_scan["dbBuilt"] is not None:
                raise BundleError(
                    f"{where}.osScan with status=not-applicable must have scanner=none, dbBuilt=null"
                )
        else:
            if os_scan["status"] != "pass":
                raise BundleError(f"{where}.osScan.status must be 'pass'")
            _require_hex(os_scan["scanner"], HEX40, f"{where}.osScan.scanner")
            db_built = os_scan["dbBuilt"]
            if not isinstance(db_built, str) or RFC3339_UTC.fullmatch(db_built) is None:
                raise BundleError(f"{where}.osScan.dbBuilt must be an RFC3339 UTC timestamp")

    disk_meta = _exact_keys(
        images["workspace-disk"]["diskMetadata"],
        (
            "workspaceImage",
            "verityRootHash",
            "veritySalt",
            "dmVerityRootHash",
            "dmVerityDataBlocks",
        ),
        "images.workspace-disk.diskMetadata",
    )
    ws = images["workspace"]
    expected_ws_ref = f"{ws['repository']}@{ws['digest']}"
    if disk_meta["workspaceImage"] != expected_ws_ref:
        raise BundleError("workspace-disk.diskMetadata.workspaceImage must equal images.workspace")
    _require_hex(disk_meta["verityRootHash"], HEX64, "diskMetadata.verityRootHash")
    _require_hex(disk_meta["veritySalt"], HEX32, "diskMetadata.veritySalt")
    _require_hex(disk_meta["dmVerityRootHash"], HEX64, "diskMetadata.dmVerityRootHash")
    _require_positive_int(disk_meta["dmVerityDataBlocks"], "diskMetadata.dmVerityDataBlocks")
    return root


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="40-char candidate source SHA")
    parser.add_argument("--source-tree", help="optional 40-char candidate tree SHA")
    parser.add_argument("--expected-registry", help="optional expected registry host")
    parser.add_argument("--release-record", required=True, type=Path, help="path to Dev release.json")
    args = parser.parse_args()

    try:
        _require_hex(args.commit, HEX40, "--commit", non_zero=True)
        if args.source_tree is not None:
            _require_hex(args.source_tree, HEX40, "--source-tree", non_zero=True)
        raw = args.release_record.read_text(encoding="utf-8")
        doc = json.loads(
            raw,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        validated = validate_atomic_bundle(
            doc,
            expected_commit=args.commit,
            expected_tree=args.source_tree,
            expected_registry=args.expected_registry,
        )
    except (BundleError, OSError, json.JSONDecodeError) as error:
        print(f"dev-atomic-bundle: FAIL: {error}", file=sys.stderr)
        return 1

    print(
        f"dev-atomic-bundle: OK: schemaVersion=2 manifest={validated['manifestDigest'][:19]} "
        f"components={len(validated['images'])} for {args.commit[:12]}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
