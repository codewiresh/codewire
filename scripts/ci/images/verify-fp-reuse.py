#!/usr/bin/env python3
"""Fail-closed Harbor fp-<hash> reuse-or-build verification (#8904).

Before a build job skips building a component, or before `publish-release-manifest`
records a reused image digest, this script verifies every cryptographic and
provenance invariant on `<registry>/codewire/<repo>:fp-<fingerprint>`:

1. Tag resolution: `:fp-<fingerprint>` resolves to a lowercase `sha256:<64-hex>` digest.
2. Cosign signature: `<repository>@<digest>` carries a valid signature under the
   pinned public key (`codewire-runtime-signing.pub`, or `codewire-support-signing.pub`
   for `workspace`) with `dev.codewire.image-family=<cosign_family>` and
   `dev.codewire.verified=main-ci` (`--new-bundle-format=true`).
3. Git lineage: `dev.codewire.source-sha` (`builtFromSha`) from the verified
   signature is a valid 40-hex commit that is either an ancestor of `--head-sha`,
   or a descendant of `--head-sha` on the same linear history whose recomputed
   input fingerprint for this component matches `--head-sha` and `--fingerprint`
   identically (handling the race where a newer `main` commit with identical
   component inputs tags `:fp-<fingerprint>` first). Side-branch commits and
   descendants with changed inputs fail closed.
4. OS-package scan pass: for all OS-scanned families (everything except
   `workspace-disk`), `<repository>@<digest>` carries a valid Cosign signature
   with `dev.codewire.os-scan=pass`, the current pinned scanner revision
   (`EXPECTED_OS_SCAN_SUPPLYCHAIN`), and a valid RFC3339 UTC `db-built` timestamp.

Any missing tag, signature mismatch, non-ancestor source commit, or stale OS-scan
revision fails closed (`reusable=false`), instructing the caller to perform a clean
build from `GITHUB_SHA` (or exiting non-zero under `--strict`).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
EXPECTED_OS_SCAN_SUPPLYCHAIN = "47a53e3035dbbd040f3249bd2ac858617a7c8fd7"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
REGISTRY_RE = re.compile(r"^[a-z0-9]+([.-][a-z0-9]+)*(:[0-9]+)?$")
RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|\+00:00)$"
)


@dataclass(frozen=True)
class FamilySpec:
    manifest_name: str
    repository_path: str
    cosign_family: str
    os_scan_required: bool
    uses_support_key: bool = False
    os_scan_optional: bool = False


FAMILY_SPECS: dict[str, FamilySpec] = {
    "dashboard": FamilySpec("dashboard", "codewire/dashboard", "dashboard", True),
    "derp": FamilySpec("derp", "codewire/derp", "derp", True),
    "daemon": FamilySpec("daemon", "codewire/daemon", "daemon", True),
    "services": FamilySpec("services", "codewire/services", "services", True),
    "mesh": FamilySpec("mesh", "codewire/mesh", "mesh", True),
    "pod-runtime": FamilySpec("pod-runtime", "codewire/pod-runtime", "pod-runtime", True),
    "cw-metal-worker": FamilySpec("cw-metal-worker", "codewire/metal-worker", "metal-worker", True),
    "metal-worker": FamilySpec("cw-metal-worker", "codewire/metal-worker", "metal-worker", True),
    "cw-egress": FamilySpec("cw-egress", "codewire/egress", "egress", True),
    "egress": FamilySpec("cw-egress", "codewire/egress", "egress", True),
    "kvm-device-plugin": FamilySpec(
        "kvm-device-plugin", "codewire/kvm-device-plugin", "kvm-device-plugin", True
    ),
    "trustee-custody": FamilySpec(
        "trustee-custody", "codewire/trustee-custody", "trustee-custody", True
    ),
    "workspace": FamilySpec(
        "workspace",
        "codewire/workspace",
        "workspace",
        os_scan_required=False,
        uses_support_key=True,
        os_scan_optional=True,
    ),
    "workspace-disk": FamilySpec(
        "workspace-disk", "codewire/workspace-disk", "workspace-disk", False
    ),
}


def _fail_result(
    spec: FamilySpec,
    registry: str,
    fingerprint: str,
    reason: str,
    detail: str,
    *,
    digest: str | None = None,
    built_from_sha: str | None = None,
) -> dict[str, Any]:
    repository = f"{registry}/{spec.repository_path}"
    return {
        "reusable": False,
        "family": spec.manifest_name,
        "repository": repository,
        "fingerprint": fingerprint,
        "digest": digest,
        "ref": f"{repository}@{digest}" if digest else None,
        "builtFromSha": built_from_sha,
        "osScan": (
            {"status": "not-applicable", "scanner": "none", "dbBuilt": None}
            if not spec.os_scan_required
            else None
        ),
        "reason": reason,
        "detail": detail,
    }


def resolve_fp_tag_digest(
    repository: str,
    fingerprint: str,
    *,
    docker_bin: str = "docker",
    tag_resolver: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[str | None, str | None]:
    """Resolve `<repository>:fp-<fingerprint>` to a sha256 digest.

    Returns `(digest, error_reason)`.
    """
    tag_ref = f"{repository}:fp-{fingerprint}"
    run_env = os.environ.copy() if env is None else env.copy()

    if tag_resolver:
        cmd = [tag_resolver, repository, f"fp-{fingerprint}"]
    else:
        cmd = [
            docker_bin,
            "buildx",
            "imagetools",
            "inspect",
            "--format",
            "{{json .Manifest}}",
            tag_ref,
        ]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=run_env, check=False)
    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        if re.search(
            r"(manifest unknown|manifest[^\x00-\x1f]*not found|name unknown|: not found|status code: 404)",
            stderr,
            re.IGNORECASE,
        ) or proc.returncode == 3:
            return None, "missing_tag"
        return None, f"registry_lookup_failed: {stderr[:200]}"

    raw = proc.stdout.strip()
    if DIGEST_RE.fullmatch(raw):
        return raw, None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None, "invalid_digest"
    digest = parsed.get("digest") if isinstance(parsed, dict) else None
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        return None, "invalid_digest"
    return digest, None


def verify_cosign_main_signature(
    ref: str,
    spec: FamilySpec,
    public_key: Path,
    *,
    cosign_bin: str = "cosign",
    env: dict[str, str] | None = None,
) -> tuple[list[str] | None, str | None]:
    """Verify the main-CI Cosign signature and return all verified source SHAs."""
    run_env = (os.environ.copy() if env is None else env.copy())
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
        f"dev.codewire.image-family={spec.cosign_family}",
        "--annotations",
        "dev.codewire.verified=main-ci",
        "--output",
        "json",
        ref,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=run_env, check=False)
    if proc.returncode != 0:
        return None, f"cosign_mismatch: {(proc.stderr or proc.stdout).strip()[:200]}"
    try:
        entries = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return None, f"cosign_invalid_json: {exc}"
    if not isinstance(entries, list) or not entries:
        return None, "cosign_empty_signatures"

    source_shas: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        optional = entry.get("optional")
        if not isinstance(optional, dict):
            continue
        if optional.get("dev.codewire.image-family") != spec.cosign_family:
            continue
        if optional.get("dev.codewire.verified") != "main-ci":
            continue
        sha = optional.get("dev.codewire.built-from-sha")
        if not (isinstance(sha, str) and HEX40_RE.fullmatch(sha) and sha != "0" * 40):
            sha = optional.get("dev.codewire.source-sha")
        if isinstance(sha, str) and HEX40_RE.fullmatch(sha) and sha != "0" * 40:
            if sha not in source_shas:
                source_shas.append(sha)
    if not source_shas:
        return None, "cosign_missing_source_sha"
    return source_shas, None


def _load_component_fingerprint_module():
    path = Path(__file__).resolve().parent / "component-fingerprint.py"
    spec = importlib.util.spec_from_file_location("codewire_ci_component_fp", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load helper module {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def verify_ancestor(
    repo: Path,
    candidate_shas: list[str],
    head_sha: str,
    *,
    family: str | None = None,
    fingerprint: str | None = None,
    git_bin: str = "git",
) -> tuple[str | None, str | None, str | None]:
    """Return `(matched_sha, fail_reason, fail_detail)` for verified source lineage.

    Accepts a verified `source-sha` that is either:
    1. An ancestor of `head_sha` (including `head_sha` itself), or
    2. A descendant of `head_sha` (same linear history, never a side branch) whose
       recomputed component input fingerprint matches `head_sha` and `fingerprint`.
    """
    for sha in candidate_shas:
        proc = subprocess.run(
            [git_bin, "-C", str(repo), "merge-base", "--is-ancestor", sha, head_sha],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return sha, None, None

    descendants: list[str] = []
    for sha in candidate_shas:
        proc = subprocess.run(
            [git_bin, "-C", str(repo), "merge-base", "--is-ancestor", head_sha, sha],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            descendants.append(sha)

    if descendants and family is not None and fingerprint is not None:
        manifest_name = FAMILY_SPECS[family].manifest_name if family in FAMILY_SPECS else family
        try:
            fp_mod = _load_component_fingerprint_module()
            head_fp = fp_mod.compute_fingerprints(repo, head_sha, [manifest_name])[manifest_name]
        except Exception as exc:
            return (
                None,
                "fingerprint_mismatch",
                f"descendant source SHA(s) {descendants} cannot be verified against {head_sha}: {exc}",
            )
        if head_fp != fingerprint:
            return (
                None,
                "fingerprint_mismatch",
                f"head {head_sha} input fingerprint {head_fp} != declared {fingerprint} for {manifest_name}",
            )
        mismatch_details: list[str] = []
        for sha in descendants:
            try:
                cand_fp = fp_mod.compute_fingerprints(repo, sha, [manifest_name])[manifest_name]
            except Exception as exc:
                mismatch_details.append(f"{sha}: {exc}")
                continue
            if cand_fp == fingerprint:
                return sha, None, None
            mismatch_details.append(f"{sha} has fingerprint {cand_fp} != {fingerprint}")
        return (
            None,
            "fingerprint_mismatch",
            f"descendant source SHA(s) for {manifest_name} do not match input fingerprint: "
            + "; ".join(mismatch_details),
        )

    return None, "not_ancestor", f"source SHA(s) {candidate_shas} are not ancestors of {head_sha}"


def verify_cosign_os_scan(
    ref: str,
    spec: FamilySpec,
    public_key: Path,
    expected_scanner: str,
    *,
    cosign_bin: str = "cosign",
    env: dict[str, str] | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Verify the dev.codewire.os-scan=pass signature and pinned scanner revision."""
    if not spec.os_scan_required and not spec.os_scan_optional:
        return {"status": "not-applicable", "scanner": "none", "dbBuilt": None}, None

    run_env = (os.environ.copy() if env is None else env.copy())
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
        f"dev.codewire.image-family={spec.cosign_family}",
        "--annotations",
        "dev.codewire.os-scan=pass",
        "--output",
        "json",
        ref,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=run_env, check=False)
    if proc.returncode != 0:
        if spec.os_scan_optional:
            # support-images.yaml scans workspace in its credential-free
            # scan-support-images job without attaching a Cosign os-scan=pass
            # attestation; accept absence while still rejecting stale attestations.
            return {"status": "not-applicable", "scanner": "none", "dbBuilt": None}, None
        return None, f"missing_os_scan_signature: {(proc.stderr or proc.stdout).strip()[:200]}"
    try:
        entries = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return None, f"os_scan_invalid_json: {exc}"
    if not isinstance(entries, list) or not entries:
        if spec.os_scan_optional:
            return {"status": "not-applicable", "scanner": "none", "dbBuilt": None}, None
        return None, "os_scan_empty_signatures"

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        optional = entry.get("optional")
        if not isinstance(optional, dict):
            continue
        if optional.get("dev.codewire.image-family") != spec.cosign_family:
            continue
        if optional.get("dev.codewire.os-scan") != "pass":
            continue
        scanner = optional.get("dev.codewire.os-scan-scanner")
        db_built = optional.get("dev.codewire.os-scan-db-built")
        if (
            scanner == expected_scanner
            and isinstance(db_built, str)
            and RFC3339_UTC_RE.fullmatch(db_built)
        ):
            return {
                "status": "pass",
                "scanner": scanner,
                "dbBuilt": db_built,
            }, None

    return None, f"stale_or_invalid_os_scan: expected scanner {expected_scanner}"


def check_fp_reuse(
    *,
    family: str,
    fingerprint: str,
    head_sha: str,
    public_key: Path,
    registry: str,
    repo: Path = ROOT,
    expected_scanner: str = EXPECTED_OS_SCAN_SUPPLYCHAIN,
    digest_override: str | None = None,
    docker_bin: str = "docker",
    cosign_bin: str = "cosign",
    git_bin: str = "git",
    tag_resolver: str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run all fail-closed reuse checks for one component fingerprint."""
    if family not in FAMILY_SPECS:
        raise ValueError(f"unsupported family: {family}")
    spec = FAMILY_SPECS[family]
    if not HEX64_RE.fullmatch(fingerprint):
        raise ValueError(f"fingerprint must be 64 lowercase hex chars, got {fingerprint!r}")
    if not HEX40_RE.fullmatch(head_sha) or head_sha == "0" * 40:
        raise ValueError(f"head_sha must be a non-zero 40 lowercase hex SHA, got {head_sha!r}")
    if not REGISTRY_RE.fullmatch(registry):
        raise ValueError(f"invalid registry host: {registry!r}")
    if not HEX40_RE.fullmatch(expected_scanner):
        raise ValueError(f"invalid expected_scanner revision: {expected_scanner!r}")
    if not public_key.is_file() or public_key.is_symlink():
        raise ValueError(f"public key is missing or a symlink: {public_key}")

    repository = f"{registry}/{spec.repository_path}"

    if digest_override is not None:
        if not DIGEST_RE.fullmatch(digest_override):
            return _fail_result(
                spec, registry, fingerprint, "invalid_digest", f"invalid digest {digest_override!r}"
            )
        digest = digest_override
    else:
        digest, err = resolve_fp_tag_digest(
            repository,
            fingerprint,
            docker_bin=docker_bin,
            tag_resolver=tag_resolver,
            env=env,
        )
        if digest is None:
            reason = "missing_tag" if err == "missing_tag" else "tag_resolution_failed"
            return _fail_result(spec, registry, fingerprint, reason, err or "missing fp tag")

    ref = f"{repository}@{digest}"

    source_shas, cosign_err = verify_cosign_main_signature(
        ref, spec, public_key, cosign_bin=cosign_bin, env=env
    )
    if source_shas is None:
        return _fail_result(
            spec,
            registry,
            fingerprint,
            "cosign_mismatch",
            cosign_err or "Cosign verification failed",
            digest=digest,
        )

    built_from_sha, lineage_reason, ancestor_err = verify_ancestor(
        repo,
        source_shas,
        head_sha,
        family=spec.manifest_name,
        fingerprint=fingerprint,
        git_bin=git_bin,
    )
    if built_from_sha is None:
        return _fail_result(
            spec,
            registry,
            fingerprint,
            lineage_reason or "not_ancestor",
            ancestor_err or "signed source SHA is not an ancestor of head",
            digest=digest,
        )

    os_scan, scan_err = verify_cosign_os_scan(
        ref,
        spec,
        public_key,
        expected_scanner,
        cosign_bin=cosign_bin,
        env=env,
    )
    if os_scan is None:
        return _fail_result(
            spec,
            registry,
            fingerprint,
            "stale_os_scan",
            scan_err or "OS-scan pass signature missing or stale",
            digest=digest,
            built_from_sha=built_from_sha,
        )

    return {
        "reusable": True,
        "family": spec.manifest_name,
        "repository": repository,
        "fingerprint": fingerprint,
        "digest": digest,
        "ref": ref,
        "builtFromSha": built_from_sha,
        "osScan": os_scan,
        "reason": "verified",
        "detail": f"reused verified {ref} built from {built_from_sha}",
    }


def write_github_output(result: dict[str, Any]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    lines = [
        f"reusable={'true' if result['reusable'] else 'false'}\n",
        f"state={'present' if result['reusable'] else 'absent'}\n",
        f"digest={result.get('digest') or ''}\n",
        f"ref={result.get('ref') or ''}\n",
        f"built_from_sha={result.get('builtFromSha') or ''}\n",
        f"reason={result.get('reason') or ''}\n",
    ]
    with Path(output_path).open("a", encoding="utf-8") as handle:
        handle.writelines(lines)


def _parse_rfc3339_utc(value: str) -> datetime | None:
    if not RFC3339_UTC_RE.fullmatch(value):
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def check_os_scan_reuse(
    *,
    family: str,
    ref: str,
    public_key: Path,
    expected_scanner: str = EXPECTED_OS_SCAN_SUPPLYCHAIN,
    max_db_age_hours: int = 120,
    now_utc: datetime | None = None,
    cosign_bin: str = "cosign",
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Fail-closed check whether an exact digest already has a fresh os-scan=pass signature."""
    if family not in FAMILY_SPECS:
        raise ValueError(f"unsupported family: {family}")
    spec = FAMILY_SPECS[family]
    if not spec.os_scan_required:
        raise ValueError(f"family {family} does not use OS-package scans")
    if "@" not in ref or not DIGEST_RE.fullmatch(ref.rsplit("@", 1)[1]):
        raise ValueError(f"ref must be an exact digest reference, got {ref!r}")
    if not HEX40_RE.fullmatch(expected_scanner):
        raise ValueError(f"invalid expected_scanner revision: {expected_scanner!r}")
    if not public_key.is_file() or public_key.is_symlink():
        raise ValueError(f"public key is missing or a symlink: {public_key}")
    if max_db_age_hours < 0:
        raise ValueError(f"max_db_age_hours must be non-negative, got {max_db_age_hours}")

    os_scan, scan_err = verify_cosign_os_scan(
        ref,
        spec,
        public_key,
        expected_scanner,
        cosign_bin=cosign_bin,
        env=env,
    )
    if os_scan is None:
        return {
            "reusable": False,
            "family": spec.manifest_name,
            "ref": ref,
            "osScan": None,
            "reason": "stale_os_scan",
            "detail": scan_err or "OS-scan pass signature missing or stale",
        }

    db_built_str = os_scan.get("dbBuilt")
    db_built_dt = _parse_rfc3339_utc(db_built_str) if isinstance(db_built_str, str) else None
    if db_built_dt is None:
        return {
            "reusable": False,
            "family": spec.manifest_name,
            "ref": ref,
            "osScan": None,
            "reason": "invalid_os_scan_timestamp",
            "detail": f"invalid os-scan db-built timestamp: {db_built_str!r}",
        }

    if max_db_age_hours > 0:
        reference_now = now_utc or datetime.now(timezone.utc)
        age = reference_now - db_built_dt
        if age < timedelta(minutes=-5) or age > timedelta(hours=max_db_age_hours):
            return {
                "reusable": False,
                "family": spec.manifest_name,
                "ref": ref,
                "osScan": os_scan,
                "reason": "expired_os_scan_db",
                "detail": (
                    f"os-scan db-built {db_built_str} is outside allowed age "
                    f"({max_db_age_hours}h) at {reference_now.isoformat()}"
                ),
            }

    return {
        "reusable": True,
        "family": spec.manifest_name,
        "ref": ref,
        "osScan": os_scan,
        "reason": "verified",
        "detail": f"reused verified os-scan=pass on {ref} (dbBuilt={db_built_str})",
    }


def check_ghcr_mirror_reuse(
    *,
    bundle_path: Path,
    public_key: Path,
    built_from_by_family: dict[str, str],
    skopeo_runner: str = "scripts/ci/images/run-skopeo-container.sh",
    cosign_bin: str = "cosign",
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Fail-closed check whether all 5 runtime bundle digests are already mirrored & signed in GHCR."""
    if not bundle_path.is_file() or bundle_path.is_symlink():
        raise ValueError(f"bundle is missing or a symlink: {bundle_path}")
    if not public_key.is_file() or public_key.is_symlink():
        raise ValueError(f"public key is missing or a symlink: {public_key}")

    try:
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "reusable": False,
            "reason": "invalid_bundle",
            "detail": f"cannot parse runtime image bundle: {exc}",
            "families": {},
        }

    images = bundle.get("images")
    if not isinstance(images, list) or len(images) != 5:
        return {
            "reusable": False,
            "reason": "invalid_bundle",
            "detail": "runtime bundle must contain exactly 5 images",
            "families": {},
        }

    run_env = os.environ.copy() if env is None else env.copy()
    run_env.pop("BAO_ADDR", None)
    run_env.pop("BAO_TOKEN", None)
    run_env.setdefault("GOMAXPROCS", "2")

    required_families = {"dashboard", "derp", "daemon", "services", "mesh"}
    seen_families: set[str] = set()
    family_results: dict[str, dict[str, Any]] = {}

    for entry in images:
        if not isinstance(entry, dict):
            return {
                "reusable": False,
                "reason": "invalid_bundle",
                "detail": "malformed runtime bundle entry",
                "families": family_results,
            }
        family = entry.get("family")
        harbor_ref = entry.get("ref")
        if family not in required_families or not isinstance(harbor_ref, str) or "@" not in harbor_ref:
            return {
                "reusable": False,
                "reason": "invalid_bundle",
                "detail": f"unsupported bundle family or ref: {family!r} {harbor_ref!r}",
                "families": family_results,
            }
        seen_families.add(family)
        digest = harbor_ref.rsplit("@", 1)[1]
        if not DIGEST_RE.fullmatch(digest):
            return {
                "reusable": False,
                "reason": "invalid_digest",
                "detail": f"invalid digest for {family}: {digest!r}",
                "families": family_results,
            }
        built_from = built_from_by_family.get(family, "")
        if not HEX40_RE.fullmatch(built_from) or built_from == "0" * 40:
            return {
                "reusable": False,
                "reason": "missing_built_from",
                "detail": f"missing or invalid built-from SHA for {family}: {built_from!r}",
                "families": family_results,
            }

        ghcr_ref = f"ghcr.io/codewiresh/{family}@{digest}"
        inspect_proc = subprocess.run(
            [skopeo_runner, "inspect", "--no-creds", "--format", "{{.Digest}}", f"docker://{ghcr_ref}"],
            capture_output=True,
            text=True,
            env=run_env,
            check=False,
        )
        if inspect_proc.returncode != 0 or inspect_proc.stdout.strip() != digest:
            family_results[family] = {
                "reusable": False,
                "ghcrRef": ghcr_ref,
                "reason": "ghcr_digest_absent",
                "detail": (inspect_proc.stderr or inspect_proc.stdout).strip()[:200],
            }
            return {
                "reusable": False,
                "reason": "ghcr_digest_absent",
                "detail": f"{family} not anonymously present in GHCR at {ghcr_ref}",
                "families": family_results,
            }

        cosign_proc = subprocess.run(
            [
                cosign_bin,
                "verify",
                "--key",
                str(public_key),
                "--insecure-ignore-tlog",
                "--new-bundle-format=true",
                "--annotations",
                f"dev.codewire.image-family={family}",
                "--annotations",
                "dev.codewire.verified=main-ci",
                "--annotations",
                f"dev.codewire.built-from-sha={built_from}",
                "--output",
                "json",
                ghcr_ref,
            ],
            capture_output=True,
            text=True,
            env=run_env,
            check=False,
        )
        if cosign_proc.returncode != 0:
            family_results[family] = {
                "reusable": False,
                "ghcrRef": ghcr_ref,
                "reason": "ghcr_signature_absent",
                "detail": (cosign_proc.stderr or cosign_proc.stdout).strip()[:200],
            }
            return {
                "reusable": False,
                "reason": "ghcr_signature_absent",
                "detail": f"{family} lacks verified main-ci Cosign signature in GHCR at {ghcr_ref}",
                "families": family_results,
            }
        family_results[family] = {
            "reusable": True,
            "ghcrRef": ghcr_ref,
            "builtFromSha": built_from,
            "reason": "verified",
        }

    if seen_families != required_families:
        return {
            "reusable": False,
            "reason": "incomplete_bundle",
            "detail": f"missing families in bundle: {sorted(required_families - seen_families)}",
            "families": family_results,
        }

    return {
        "reusable": True,
        "reason": "verified",
        "detail": "all 5 exact runtime digests are already mirrored and signed in GHCR",
        "families": family_results,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="Check whether a Harbor fp-<hash> image can be reused")
    check.add_argument("--family", required=True, choices=tuple(FAMILY_SPECS))
    check.add_argument("--fingerprint", required=True)
    check.add_argument("--head-sha", required=True)
    check.add_argument("--public-key", type=Path, required=True)
    check.add_argument(
        "--registry",
        default=os.environ.get("CODEWIRE_IMAGE_REGISTRY", ""),
        help="Image registry host (defaults to CODEWIRE_IMAGE_REGISTRY)",
    )
    check.add_argument("--repo", type=Path, default=ROOT)
    check.add_argument("--expected-scanner", default=EXPECTED_OS_SCAN_SUPPLYCHAIN)
    check.add_argument(
        "--digest",
        default=None,
        help="Optional explicit sha256:... digest to verify instead of resolving :fp-<hash>",
    )
    check.add_argument("--github-output", action="store_true")
    check.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero when the image is not reusable",
    )

    os_scan_p = sub.add_parser(
        "check-os-scan",
        help="Check whether an exact Harbor digest already has a fresh verified os-scan=pass signature",
    )
    os_scan_p.add_argument("--family", required=True, choices=tuple(FAMILY_SPECS))
    os_scan_p.add_argument("--ref", required=True)
    os_scan_p.add_argument("--public-key", type=Path, required=True)
    os_scan_p.add_argument("--expected-scanner", default=EXPECTED_OS_SCAN_SUPPLYCHAIN)
    os_scan_p.add_argument("--max-db-age-hours", type=int, default=120)
    os_scan_p.add_argument("--now", default=None, help="Optional RFC3339 UTC timestamp for testing")
    os_scan_p.add_argument("--github-output", action="store_true")
    os_scan_p.add_argument("--strict", action="store_true")

    ghcr_p = sub.add_parser(
        "check-ghcr-mirror",
        help="Check whether all 5 runtime bundle digests are already mirrored and signed in GHCR",
    )
    ghcr_p.add_argument("--bundle", type=Path, required=True)
    ghcr_p.add_argument("--public-key", type=Path, required=True)
    ghcr_p.add_argument(
        "--built-from",
        action="append",
        default=[],
        help="Per-family built-from SHA in family=sha format (required for all 5 families)",
    )
    ghcr_p.add_argument("--github-output", action="store_true")
    ghcr_p.add_argument("--strict", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        if args.command == "check":
            result = check_fp_reuse(
                family=args.family,
                fingerprint=args.fingerprint,
                head_sha=args.head_sha,
                public_key=args.public_key,
                registry=args.registry,
                repo=args.repo,
                expected_scanner=args.expected_scanner,
                digest_override=args.digest,
                docker_bin=os.environ.get("DOCKER_BIN", "docker"),
                cosign_bin=os.environ.get("CODEWIRE_COSIGN_BIN", "cosign"),
                git_bin=os.environ.get("GIT_BIN", "git"),
                tag_resolver=os.environ.get("CODEWIRE_FP_TAG_RESOLVER") or None,
            )
        elif args.command == "check-os-scan":
            now_utc = None
            if args.now is not None:
                now_utc = _parse_rfc3339_utc(args.now)
                if now_utc is None:
                    raise ValueError(f"invalid --now RFC3339 UTC timestamp: {args.now!r}")
            result = check_os_scan_reuse(
                family=args.family,
                ref=args.ref,
                public_key=args.public_key,
                expected_scanner=args.expected_scanner,
                max_db_age_hours=args.max_db_age_hours,
                now_utc=now_utc,
                cosign_bin=os.environ.get("CODEWIRE_COSIGN_BIN", "cosign"),
            )
        else:
            built_from_map: dict[str, str] = {}
            for item in args.built_from:
                if "=" not in item:
                    raise ValueError(f"invalid --built-from entry (expected family=sha): {item!r}")
                fam, sha = item.split("=", 1)
                built_from_map[fam] = sha
            result = check_ghcr_mirror_reuse(
                bundle_path=args.bundle,
                public_key=args.public_key,
                built_from_by_family=built_from_map,
                skopeo_runner=os.environ.get(
                    "SKOPEO_RUNNER", str(ROOT / "scripts/ci/images/run-skopeo-container.sh")
                ),
                cosign_bin=os.environ.get("CODEWIRE_COSIGN_BIN", "cosign"),
            )
    except ValueError as exc:
        print(f"verify-fp-reuse: ERROR: {exc}", file=sys.stderr)
        return 2

    if args.github_output:
        write_github_output(result)
    print(json.dumps(result, indent=2))
    if args.strict and not result["reusable"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
