#!/usr/bin/env python3
"""Prove that a release may ship a runtime image carried forward from an earlier commit.

deploy-dev.yaml carries forward an unaffected runtime image family
(dashboard, daemon, derp, services, or mesh) from the deployed baseline commit
when the planner finds that family's inputs identical between the baseline and
head commits (build-push-runtime-images.sh, #2353). The carried-forward image
is the earlier commit's exact digest, unchanged, so its SLSA provenance names
the commit that built it.

Before build-push-image.sh (with REQUIRE_EXISTING_SOURCE_IMAGE=1) accepts that
provenance for a release, it derives the same carry-forward decision again from
Git: this checkout's planner, the release commit's own policy, and a
deployed-source baseline naming the building commit. The carry-forward holds
only when apply-deploy-plan.py certifies that baseline valid and that exact
runtime family unaffected.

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
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
ZERO_SHA = "0" * 40
RUNTIME_FAMILIES = {
    "dashboard": "dashboard_image",
    "daemon": "daemon_image",
    "derp": "derp_image",
    "services": "services_image",
    "mesh": "mesh_image",
}


def _load(name: str, filename: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


planner = _load("codewire_ci_planner_runtime_alias", "planner.py")
deploy_plan = _load("codewire_ci_apply_deploy_plan_alias", "apply-deploy-plan.py")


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
        tree = subprocess.run(
            ["git", "rev-parse", f"{source}^{{tree}}"],
            cwd=repository,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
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
