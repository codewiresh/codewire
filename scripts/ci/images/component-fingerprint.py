#!/usr/bin/env python3
"""Compute and verify deterministic per-component input fingerprints (#8904).

Uses `scripts/ci/plan/planner.py` and `scripts/ci/plan/artifact-graph.json` as
the single source of truth so fingerprints computed during `deploy-dev`,
`publish-release-manifest`, and `promote-dev`/`promote-prod` are byte-identical.

Test-only exclusion invariant (enforced fail-closed in `planner.rust_test_only_sources`):
only paths provably excluded from every shipped binary/image are omitted from
component fingerprints — specifically `#[cfg(test)]`-only `src/` modules and
Rust package `<pkg>/tests/**` integration test directories whose `Cargo.toml`
declares no non-test target under `tests/` and that are not reached via
`include*!` or non-test `#[path]` (or any `#[path]` from packages in
`TEST_BINARY_PACKAGE_DIRECTORIES`).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# Canonical mapping from release-manifest component name to artifact-graph.json key.
COMPONENT_TO_ARTIFACT: dict[str, str] = {
    "dashboard": "dashboard_image",
    "derp": "derp_image",
    "daemon": "daemon_image",
    "services": "services_image",
    "mesh": "mesh_image",
    "pod-runtime": "pod_runtime_image",
    "cw-metal-worker": "metal_worker_image",
    "cw-egress": "egress_image",
    "kvm-device-plugin": "kvm_device_plugin_image",
    "workspace": "workspace_image",
    "workspace-disk": "workspace_disk_image",
    "trustee-custody": "trustee_custody_image",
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


class FingerprintError(RuntimeError):
    """Raised when a component input fingerprint cannot be computed or mismatches."""


def _load_planner(repo: Path):
    planner_path = repo / "scripts/ci/plan/planner.py"
    if not planner_path.is_file():
        planner_path = ROOT / "scripts/ci/plan/planner.py"
    spec = importlib.util.spec_from_file_location("codewire_ci_planner_fp", planner_path)
    if spec is None or spec.loader is None:
        raise FingerprintError(f"cannot load planner module from {planner_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def compute_fingerprints(
    repo: Path,
    commit: str = "HEAD",
    components: tuple[str, ...] | list[str] | None = None,
) -> dict[str, str]:
    """Compute deterministic SHA-256 input fingerprints for the requested components."""
    requested = tuple(components) if components is not None else REQUIRED_COMPONENTS
    unknown = [name for name in requested if name not in COMPONENT_TO_ARTIFACT]
    if unknown:
        raise FingerprintError(f"unknown manifest component(s): {', '.join(unknown)}")

    planner = _load_planner(repo)
    try:
        resolved_commit = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--verify", f"{commit}^{{commit}}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        with tempfile.TemporaryDirectory(prefix="codewire-component-fp-") as tmp:
            head_tree = Path(tmp) / "tree"
            head_index = planner.export_git_tree(
                repo, resolved_commit, head_tree, return_index=True
            )
            assert head_index is not None
            graph_path = head_tree / "scripts/ci/plan/artifact-graph.json"
            if not graph_path.is_file():
                raise FingerprintError("commit tree omits scripts/ci/plan/artifact-graph.json")
            graph = json.loads(graph_path.read_text(encoding="utf-8"))
            if graph.get("schema") != "codewire.ci-artifact-graph/v1":
                raise FingerprintError("unsupported artifact-graph.json schema")
            artifacts = graph.get("artifacts")
            if not isinstance(artifacts, dict):
                raise FingerprintError("artifact-graph.json omits artifacts map")
            rust_toolchain = (
                planner.trusted_rust_toolchain(head_tree)
                if (head_tree / "rust-toolchain.toml").is_file()
                else None
            )
            cache: dict[str, Any] = {}
            cargo_universes: dict[str, Any] = {}
            result: dict[str, str] = {}
            for component in requested:
                artifact_name = COMPONENT_TO_ARTIFACT[component]
                if artifact_name not in artifacts:
                    raise FingerprintError(
                        f"artifact graph omits {artifact_name} for component {component}"
                    )
                computed = planner.artifact_fingerprint(
                    artifact_name,
                    head_tree,
                    graph,
                    rust_toolchain,
                    head_index,
                    cache,
                    cargo_universes=cargo_universes,
                )
                fp = computed.fingerprint
                if not isinstance(fp, str) or not HEX64_RE.fullmatch(fp):
                    raise FingerprintError(
                        f"invalid fingerprint computed for {component}: {fp!r}"
                    )
                result[component] = fp
    except Exception as exc:
        if isinstance(exc, FingerprintError):
            raise
        raise FingerprintError(f"failed to compute fingerprints at {commit}: {exc}") from exc
    return result


def verify_manifest_fingerprints(
    repo: Path,
    manifest: dict[str, Any],
    commit: str | None = None,
) -> dict[str, str]:
    """Recompute every manifest component fingerprint and fail closed on any mismatch."""
    source = manifest.get("source")
    if not isinstance(source, dict):
        raise FingerprintError("manifest is missing source object")
    target_commit = commit or source.get("sha")
    if not isinstance(target_commit, str) or not HEX40_RE.fullmatch(target_commit):
        raise FingerprintError(f"invalid target commit SHA: {target_commit!r}")
    images = manifest.get("images")
    if not isinstance(images, dict) or not images:
        raise FingerprintError("manifest is missing images map")

    components = tuple(images.keys())
    recomputed = compute_fingerprints(repo, target_commit, components)
    mismatches: list[str] = []
    for component, entry in images.items():
        if not isinstance(entry, dict):
            mismatches.append(f"{component}: entry is not an object")
            continue
        declared = entry.get("inputFingerprint")
        expected = recomputed[component]
        if declared != expected:
            mismatches.append(
                f"{component}: declared {declared!r} != recomputed {expected}"
            )
    if mismatches:
        raise FingerprintError(
            "input fingerprint verification failed: " + "; ".join(mismatches)
        )
    return recomputed


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    compute_p = sub.add_parser("compute", help="Compute component input fingerprints")
    compute_p.add_argument("--repo", type=Path, default=ROOT)
    compute_p.add_argument("--commit", default="HEAD")
    compute_p.add_argument(
        "--component",
        action="append",
        dest="components",
        choices=tuple(COMPONENT_TO_ARTIFACT),
        help="Component(s) to fingerprint (defaults to all 11 required components)",
    )
    compute_p.add_argument(
        "--include-optional",
        action="store_true",
        help="Include optional components (trustee-custody) when --component is omitted",
    )
    compute_p.add_argument(
        "--raw",
        action="store_true",
        help="Print only the 64-hex digest (requires exactly one --component)",
    )

    verify_p = sub.add_parser("verify", help="Verify manifest input fingerprints against git")
    verify_p.add_argument("--repo", type=Path, default=ROOT)
    verify_p.add_argument("--commit", default=None)
    verify_p.add_argument("--manifest", type=Path, required=True)

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        if args.command == "compute":
            if args.components:
                components: tuple[str, ...] = tuple(args.components)
            elif args.include_optional:
                components = REQUIRED_COMPONENTS + OPTIONAL_COMPONENTS
            else:
                components = REQUIRED_COMPONENTS
            if args.raw and len(components) != 1:
                raise FingerprintError("--raw requires exactly one --component")
            fingerprints = compute_fingerprints(args.repo, args.commit, components)
            if args.raw:
                print(fingerprints[components[0]])
            else:
                print(json.dumps(fingerprints, indent=2))
            return 0

        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        verify_manifest_fingerprints(args.repo, manifest, args.commit)
        print(f"Verified {len(manifest['images'])} component input fingerprints")
        return 0
    except (FingerprintError, OSError, json.JSONDecodeError) as exc:
        print(f"component-fingerprint: ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
