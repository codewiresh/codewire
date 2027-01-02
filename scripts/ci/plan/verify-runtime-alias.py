#!/usr/bin/env python3
"""Prove that a release may ship a runtime image carried forward from an earlier commit.

deploy-dev.yaml reuses an unchanged runtime image family (dashboard, daemon,
derp, services, or mesh) from an earlier commit either by carry-forward when
the planner certifies that family unaffected (#2353) or by verified
content-hash (:fp-<hash>) reuse when its component input fingerprint matches
(#9003). The reused image is the earlier commit's exact digest, unchanged, so
its SLSA provenance names the commit that built it.

Before build-push-image.sh (with REQUIRE_EXISTING_SOURCE_IMAGE=1) accepts that
provenance for a release, it proves from Git that the earlier commit has
identical inputs for that runtime family. The alias holds when either:
1. This checkout's planner and apply-deploy-plan.py certify the building commit
   as a valid deployed-source ancestor baseline and that exact runtime family
   unaffected; or
2. The building commit is a strict Git ancestor of the release commit
   (origin != source and `git merge-base --is-ancestor origin source`) and
   component-fingerprint.py computes identical 64-hex SHA-256 input
   fingerprints for that family at both commits.

Any error, non-ancestor, or fingerprint mismatch fails closed.

Usage:
  verify-runtime-alias.py --repository DIR --source SHA --origin SHA --family FAMILY

Exit 0 when the carry-forward holds, 1 when it does not, 2 on invalid arguments.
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
from types import ModuleType

HERE = Path(__file__).resolve().parent
COMPONENT_FINGERPRINT_PATH = HERE.parent / "images" / "component-fingerprint.py"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ZERO_SHA = "0" * 40
RUNTIME_FAMILIES = {
    "dashboard": "dashboard_image",
    "daemon": "daemon_image",
    "derp": "derp_image",
    "services": "services_image",
    "mesh": "mesh_image",
}


def _load_path(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _load(name: str, filename: str) -> ModuleType:
    return _load_path(name, HERE / filename)


planner = _load("codewire_ci_planner_runtime_alias", "planner.py")
deploy_plan = _load("codewire_ci_apply_deploy_plan_alias", "apply-deploy-plan.py")
component_fingerprint = _load_path(
    "codewire_ci_component_fingerprint_alias", COMPONENT_FINGERPRINT_PATH
)


class AliasRefused(RuntimeError):
    pass


def _candidate(source: str, origin: str) -> dict:
    return {
        "schema": planner.DEPLOYED_SOURCE_CANDIDATE_SCHEMA,
        "retrieval": {"valid": True, "reasons": []},
        "target": {
            "repository": "codewire/codewire",
            "head_sha": source,
        },
        "release": {
            "repository": "codewire/deploy",
            "path": "environments/dev/release.json",
            "ref": "main",
        },
        "source": {
            "repository": "codewire/codewire",
            "sha": origin,
        },
    }


def _refusal(document: dict, family: str, state: str) -> str:
    validation = document.get("baseline", {}).get("validation", {})
    if validation.get("valid") is not True:
        reasons = "; ".join(str(reason) for reason in validation.get("reasons", []))
        return f"the origin commit is not a valid baseline: {reasons or 'no reason given'}"
    detail = f"{family} {state}"
    degraded = document.get("degraded_reasons") or []
    if degraded:
        detail += "; planner degraded: " + "; ".join(str(reason) for reason in degraded)
    return f"the runtime inputs differ ({detail})"


def _verify_via_planner(
    repository: Path,
    source: str,
    origin: str,
    family: str,
    artifact: str,
) -> None:
    with tempfile.TemporaryDirectory(prefix="codewire-runtime-alias-") as temporary:
        temp = Path(temporary)
        candidate = temp / "candidate.json"
        candidate.write_text(json.dumps(_candidate(source, origin), sort_keys=True) + "\n")
        try:
            document = planner.plan(
                repository,
                source,
                source,
                source,
                deployed_source_candidate=candidate,
            )
        except planner.PlannerError as exc:
            raise AliasRefused(f"the planner failed: {exc}") from exc
        if document["baseline"]["head_commit"] != source:
            raise AliasRefused("the planner did not plan the exact release commit")
        plan_path = temp / "plan.json"
        plan_path.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
        try:
            tree_completed = subprocess.run(
                ["git", "rev-parse", f"{source}^{{tree}}"],
                cwd=repository,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise AliasRefused(f"failed to resolve release tree: {exc}") from exc
        if tree_completed.returncode != 0:
            detail = tree_completed.stderr.strip() or f"exit {tree_completed.returncode}"
            raise AliasRefused(f"failed to resolve release tree: {detail}")
        tree = tree_completed.stdout.strip()
        try:
            outputs = deploy_plan.trusted_outputs(plan_path, source, tree)
        except deploy_plan.AdapterError as exc:
            raise AliasRefused(f"the deploy plan is invalid: {exc}") from exc

    state = outputs[f"{artifact}_state"]
    if outputs["baseline_valid"] != "true" or state != "unaffected":
        raise AliasRefused(_refusal(document, family, state))
    if outputs["baseline_sha"] != origin:
        raise AliasRefused(
            f"the deploy plan resolved baseline {outputs['baseline_sha']}, not {origin}"
        )


def _resolve_exact_commit(repository: Path, commit: str, label: str) -> None:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--verify", f"{commit}^{{commit}}"],
            cwd=repository,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise AliasRefused(f"failed to resolve {label} commit {commit}: {exc}") from exc
    if completed.returncode != 0 or completed.stdout.strip() != commit:
        detail = completed.stderr.strip() or completed.stdout.strip() or f"exit {completed.returncode}"
        raise AliasRefused(f"{label} commit {commit} is absent from Git history: {detail}")


def _verify_strict_ancestor(repository: Path, origin: str, source: str) -> None:
    if origin == source:
        raise AliasRefused("origin commit must be a strict ancestor of source")
    _resolve_exact_commit(repository, origin, "origin")
    _resolve_exact_commit(repository, source, "source")
    try:
        completed = subprocess.run(
            ["git", "merge-base", "--is-ancestor", origin, source],
            cwd=repository,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise AliasRefused(f"failed to verify Git ancestry for {origin}: {exc}") from exc
    if completed.returncode != 0:
        raise AliasRefused(f"origin commit {origin} is not a strict ancestor of {source}")


def _compute_family_fingerprint(repository: Path, commit: str, family: str) -> str:
    try:
        fingerprints = component_fingerprint.compute_fingerprints(repository, commit, [family])
    except Exception as exc:
        raise AliasRefused(
            f"component fingerprint computation failed for {family} at {commit}: {exc}"
        ) from exc
    if not isinstance(fingerprints, dict):
        raise AliasRefused(
            f"component fingerprint computation returned invalid result for {family} at {commit}"
        )
    fp = fingerprints.get(family)
    if not isinstance(fp, str) or not HEX64_RE.fullmatch(fp):
        raise AliasRefused(
            f"component fingerprint computation returned invalid digest for {family} at {commit}: {fp!r}"
        )
    return fp


def _verify_via_component_fingerprint(
    repository: Path,
    source: str,
    origin: str,
    family: str,
) -> None:
    _verify_strict_ancestor(repository, origin, source)
    origin_fp = _compute_family_fingerprint(repository, origin, family)
    source_fp = _compute_family_fingerprint(repository, source, family)
    if origin_fp != source_fp:
        raise AliasRefused(
            f"component fingerprints differ for {family}: "
            f"origin {origin} has {origin_fp}, source {source} has {source_fp}"
        )


def verify(
    repository: Path,
    source: str,
    origin: str,
    family: str,
) -> None:
    """Return when ORIGIN's FAMILY image is a valid carry-forward for SOURCE; raise otherwise."""
    for label, value in (("source", source), ("origin", origin)):
        if not HEX40_RE.fullmatch(value) or value == ZERO_SHA:
            raise ValueError(f"{label} must be a full lowercase commit ID")
    if origin == source:
        raise ValueError("a runtime image built for the release commit itself is not an alias")
    artifact = RUNTIME_FAMILIES.get(family)
    if artifact is None:
        raise ValueError(f"unsupported runtime family: {family}")

    try:
        _verify_via_planner(repository, source, origin, family, artifact)
        return
    except AliasRefused as planner_exc:
        try:
            _verify_via_component_fingerprint(repository, source, origin, family)
        except AliasRefused as fp_exc:
            raise AliasRefused(f"{planner_exc}; {fp_exc}") from fp_exc


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--repository", required=True, help="Git checkout holding both commits")
    parser.add_argument("--source", required=True, help="the release commit")
    parser.add_argument("--origin", required=True, help="the commit the image was built from")
    parser.add_argument("--family", required=True, help="the runtime image family")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        verify(
            Path(args.repository).resolve(),
            args.source,
            args.origin,
            args.family,
        )
    except ValueError as exc:
        print(f"runtime alias: {exc}", file=sys.stderr)
        return 2
    except AliasRefused as exc:
        print(
            f"runtime alias: {args.source} may not ship {args.family} built for {args.origin}: {exc}",
            file=sys.stderr,
        )
        return 1
    print(
        f"runtime alias: {args.source} has the {args.family} inputs of {args.origin}, "
        f"so the {args.family} image built for {args.origin} is its own"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
