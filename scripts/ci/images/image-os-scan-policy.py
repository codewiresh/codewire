#!/usr/bin/env python3
"""OS-package image scan exceptions (OpenVEX) and findings report helper (#5402).

Subcommands:
  validate            Validate .supplychain/image-vulnerability-exceptions.json
                      syntax and field bounds (never fails on expired entries
                      here; expiry is enforced by repo_checks.py in PR/main CI
                      and by stripping expired entries in render-vex at scan
                      time).
  filter-os-sbom      Project a full SPDX SBOM down to OS packages (deb, apk,
                      rpm, alpm, gentoo, and busybox) plus the container root
                      so the blocking OS-package gate evaluates OS packages
                      without failing on language dependencies or bundled guest
                      VM kernel artifacts (#5402).
  render-vex          Convert unexpired exceptions for one image family into an
                      OpenVEX v0.2.0 document scoped to matching OS package
                      PURLs in the SPDX SBOM. Expired entries are excluded so
                      they fail the scan gate again.
  report              Parse Grype JSON output into a structured findings JSON
                      file (fixable High/Critical OS packages, excepted OS
                      packages, unfixed OS packages, and informational non-OS
                      findings), emit failure lines naming image/package/fixed
                      version, and append a Markdown summary.
  write-pass-receipt  Validate a passing findings report (zero fixable
                      High/Critical OS findings, pinned scanner, fresh DB
                      <= 120h) and write a pass receipt JSON for Cosign signing.
  verify-pass-receipt Validate a pass receipt JSON against expected image,
                      family, scanner revision, and DB freshness (<= 120h).
  --self-test         Run deterministic offline self-tests.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

MAX_EXCEPTION_DAYS = 90
MIN_REASON_LENGTH = 16

KNOWN_IMAGES = frozenset({
    "base",
    "confidential-probe",
    "daemon",
    "dashboard",
    "derp",
    "egress",
    "kvm-device-plugin",
    "mesh",
    "metal-worker",
    "pod-runtime",
    "trustee-custody",
    "services",
    "workspace",
})

ALLOWED_TOP_KEYS = frozenset({"schema_version", "exceptions"})
ALLOWED_ENTRY_KEYS = frozenset({
    "vulnerability",
    "image",
    "package",
    "reason",
    "expires",
    "issue",
})

VULN_ID_RE = re.compile(
    r"^(?:CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})$"
)
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9.+_-]{0,127}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ISSUE_RE = re.compile(r"^(?:[a-z0-9_-]+/[a-z0-9_-]+)?#[1-9][0-9]*$")

SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Negligible": 4,
    "Unknown": 5,
}
GATE_SEVERITIES = frozenset({"Critical", "High"})
# OS package ecosystems gated by #5402. Language dependencies (go-module, npm,
# python, rust-crate, etc.) and bundled non-OS guest kernel binaries without an
# OS package manager PURL are reported as non_os_informational.
OS_PURL_TYPES = frozenset({"deb", "apk", "rpm", "alpm", "gentoo"})
OS_ARTIFACT_TYPES = frozenset({"deb", "apk", "rpm", "alpm", "portage"})
MAX_DB_AGE_HOURS = 120
MAX_DB_FUTURE_SKEW_MINUTES = 10
SCANNER_REV_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_REF_RE = re.compile(r"^[a-z0-9.-]+(?::[0-9]+)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$")
RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$")
ALLOWED_PASS_RECEIPT_KEYS = frozenset({
    "schema_version",
    "status",
    "family",
    "image",
    "scanner_revision",
    "db_built",
})


def parse_rfc3339_utc(raw: Any, label: str = "timestamp") -> datetime.datetime:
    if not isinstance(raw, str) or not RFC3339_UTC_RE.match(raw):
        raise ValueError(f"{label} must be an RFC3339 UTC timestamp, got {raw!r}")
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    parsed = datetime.datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError(f"{label} is missing UTC timezone: {raw!r}")
    return parsed.astimezone(datetime.timezone.utc)


def parse_now(raw: str | None) -> datetime.datetime:
    if raw:
        return parse_rfc3339_utc(raw, "--now")
    return datetime.datetime.now(datetime.timezone.utc)


def validate_db_built_freshness(
    db_built_raw: Any,
    now: datetime.datetime,
    *,
    max_age_hours: int = MAX_DB_AGE_HOURS,
) -> str:
    built = parse_rfc3339_utc(db_built_raw, "db_built")
    max_future = now + datetime.timedelta(minutes=MAX_DB_FUTURE_SKEW_MINUTES)
    if built > max_future:
        raise ValueError(
            f"Grype DB built timestamp {db_built_raw!r} is in the future relative to {now.isoformat()}"
        )
    age = now - built
    max_age = datetime.timedelta(hours=max_age_hours)
    if age > max_age:
        raise ValueError(
            f"Grype DB built timestamp {db_built_raw!r} is older than {max_age_hours}h "
            f"(age {age} at {now.isoformat()})"
        )
    return built.strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_pass_receipt_doc(
    doc: Any,
    *,
    expected_family: str,
    expected_image: str,
    expected_scanner_rev: str,
    now: datetime.datetime,
    max_age_hours: int = MAX_DB_AGE_HOURS,
) -> tuple[str, str]:
    if expected_family not in KNOWN_IMAGES:
        raise ValueError(f"unknown image family {expected_family!r}")
    if not DIGEST_REF_RE.match(expected_image):
        raise ValueError(f"expected image is not an exact digest reference: {expected_image!r}")
    if not SCANNER_REV_RE.match(expected_scanner_rev):
        raise ValueError(f"expected scanner revision must be 40 lowercase hex chars: {expected_scanner_rev!r}")
    if not isinstance(doc, dict):
        raise ValueError("pass receipt must be a JSON object")
    extra = sorted(set(doc.keys()) - ALLOWED_PASS_RECEIPT_KEYS)
    missing = sorted(ALLOWED_PASS_RECEIPT_KEYS - set(doc.keys()))
    if extra:
        raise ValueError(f"pass receipt has unexpected keys: {', '.join(extra)}")
    if missing:
        raise ValueError(f"pass receipt is missing keys: {', '.join(missing)}")
    if doc.get("schema_version") != 1:
        raise ValueError(f"pass receipt schema_version must be 1, got {doc.get('schema_version')!r}")
    if doc.get("status") != "pass":
        raise ValueError(f"pass receipt status must be 'pass', got {doc.get('status')!r}")
    if doc.get("family") != expected_family:
        raise ValueError(f"pass receipt family {doc.get('family')!r} != expected {expected_family!r}")
    if doc.get("image") != expected_image:
        raise ValueError(f"pass receipt image {doc.get('image')!r} != expected {expected_image!r}")
    scanner_rev = doc.get("scanner_revision")
    if scanner_rev != expected_scanner_rev:
        raise ValueError(
            f"pass receipt scanner_revision {scanner_rev!r} != expected {expected_scanner_rev!r}"
        )
    db_built = validate_db_built_freshness(doc.get("db_built"), now, max_age_hours=max_age_hours)
    return str(scanner_rev), db_built


def parse_today(raw: str | None) -> datetime.date:
    if raw:
        if not ISO_DATE_RE.match(raw):
            raise ValueError(f"--today must be YYYY-MM-DD, got {raw!r}")
        return datetime.date.fromisoformat(raw)
    return datetime.datetime.now(datetime.timezone.utc).date()


def load_regular_json(path: Path, label: str) -> Any:
    if not path.exists() or path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} must exist as a regular file: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def validate_exceptions(
    document: Any,
    today: datetime.date,
    *,
    fail_on_expired: bool = False,
    source: str = ".supplychain/image-vulnerability-exceptions.json",
) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate structure and return (parsed_entries, failures)."""
    if not isinstance(document, dict):
        return [], [f"{source}: top-level value must be a JSON object"]

    failures: list[str] = []
    extra_top = sorted(set(document.keys()) - ALLOWED_TOP_KEYS)
    missing_top = sorted(ALLOWED_TOP_KEYS - set(document.keys()))
    if extra_top:
        failures.append(f"{source}: unexpected top-level keys: {', '.join(extra_top)}")
    if missing_top:
        failures.append(f"{source}: missing top-level keys: {', '.join(missing_top)}")
    if document.get("schema_version") != 1:
        failures.append(f"{source}: schema_version must be integer 1")

    raw_entries = document.get("exceptions")
    if not isinstance(raw_entries, list):
        failures.append(f"{source}: exceptions must be a JSON array")
        return [], failures

    parsed: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    max_expiry = today + datetime.timedelta(days=MAX_EXCEPTION_DAYS)
    for index, entry in enumerate(raw_entries):
        prefix = f"{source}: exceptions[{index}]"
        if not isinstance(entry, dict):
            failures.append(f"{prefix} must be a JSON object")
            continue

        extra = sorted(set(entry.keys()) - ALLOWED_ENTRY_KEYS)
        missing = sorted(ALLOWED_ENTRY_KEYS - set(entry.keys()))
        if extra:
            failures.append(f"{prefix}: unexpected keys: {', '.join(extra)}")
        if missing:
            failures.append(f"{prefix}: missing required keys: {', '.join(missing)}")

        vuln = entry.get("vulnerability")
        if not isinstance(vuln, str) or not VULN_ID_RE.match(vuln):
            failures.append(f"{prefix}: vulnerability {vuln!r} must be a CVE or GHSA ID")

        image = entry.get("image")
        if not isinstance(image, str) or image not in KNOWN_IMAGES:
            failures.append(f"{prefix}: image {image!r} is not a known image family")

        package = entry.get("package")
        if not isinstance(package, str) or not PACKAGE_RE.match(package):
            failures.append(f"{prefix}: package {package!r} must be a valid OS package name")

        reason = entry.get("reason")
        if not isinstance(reason, str) or len(reason.strip()) < MIN_REASON_LENGTH:
            failures.append(f"{prefix}: reason must be at least {MIN_REASON_LENGTH} characters")

        issue = entry.get("issue")
        if not isinstance(issue, str) or not ISSUE_RE.match(issue):
            failures.append(f"{prefix}: issue {issue!r} must reference a Forgejo issue")

        expires_raw = entry.get("expires")
        expires_date: datetime.date | None = None
        if not isinstance(expires_raw, str) or not ISO_DATE_RE.match(expires_raw):
            failures.append(f"{prefix}: expires {expires_raw!r} must be YYYY-MM-DD")
        else:
            try:
                expires_date = datetime.date.fromisoformat(expires_raw)
            except ValueError:
                failures.append(f"{prefix}: expires {expires_raw!r} is not a valid calendar date")
            else:
                if fail_on_expired and today > expires_date:
                    failures.append(f"{prefix}: exception expired on {expires_raw}")
                elif expires_date > max_expiry:
                    failures.append(
                        f"{prefix}: expires {expires_raw} exceeds {MAX_EXCEPTION_DAYS} days ahead of {today.isoformat()}"
                    )

        if isinstance(vuln, str) and isinstance(image, str) and isinstance(package, str):
            key = (vuln, image, package)
            if key in seen:
                failures.append(f"{prefix}: duplicate exception for ({vuln}, {image}, {package})")
            seen.add(key)

        if expires_date is not None and not failures:
            parsed.append({
                "vulnerability": vuln,
                "image": image,
                "package": package,
                "reason": reason.strip(),
                "expires": expires_raw,
                "expires_date": expires_date,
                "issue": issue,
            })

    return parsed, failures


def strip_purl_version(purl: str) -> str:
    """Strip @version, ?qualifiers, and #subpath from a package URL."""
    base = purl.split("#", 1)[0].split("?", 1)[0]
    if "@" in base:
        base = base.rsplit("@", 1)[0]
    return base


def purl_package_name(base_purl: str) -> str:
    """Return the package name segment of a versionless PURL."""
    tail = base_purl.rsplit("/", 1)[-1]
    return tail.split(":", 1)[-1] if ":" in tail and "/" not in base_purl else tail


def purl_type(purl: str) -> str:
    """Return the package type segment of a PURL (e.g. 'deb' from 'pkg:deb/...')."""
    if not purl.startswith("pkg:"):
        return ""
    body = purl[4:]
    return body.split("/", 1)[0].lower() if "/" in body else ""


def is_os_purl(purl: str) -> bool:
    """Return True if a PURL represents a container OS package."""
    ptype = purl_type(purl)
    if ptype in OS_PURL_TYPES:
        return True
    base = strip_purl_version(purl)
    return base == "pkg:generic/busybox"


def is_container_root_spdx_package(pkg: dict[str, Any]) -> bool:
    """Return True if an SPDX package describes the container image itself."""
    if pkg.get("primaryPackagePurpose") == "CONTAINER":
        return True
    spdx_id = str(pkg.get("SPDXID") or "")
    if spdx_id.startswith("SPDXRef-DocumentRoot-"):
        return True
    for ref in pkg.get("externalRefs") or []:
        if isinstance(ref, dict) and ref.get("referenceType") == "purl":
            loc = ref.get("referenceLocator")
            if isinstance(loc, str) and loc.startswith("pkg:oci/"):
                return True
    return False


def is_os_spdx_package(pkg: dict[str, Any]) -> bool:
    """Return True if an SPDX package carries an OS package PURL."""
    for ref in pkg.get("externalRefs") or []:
        if not isinstance(ref, dict) or ref.get("referenceType") != "purl":
            continue
        locator = ref.get("referenceLocator")
        if isinstance(locator, str) and is_os_purl(locator):
            return True
    return False


def filter_os_sbom(sbom: dict[str, Any]) -> tuple[dict[str, Any], int, int]:
    """Project an SPDX SBOM down to container root + OS packages only.

    Returns (filtered_sbom, os_package_count, non_os_package_count).
    """
    kept_packages: list[dict[str, Any]] = []
    kept_ids: set[str] = set()
    os_count = 0
    non_os_count = 0

    for pkg in sbom.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        if is_container_root_spdx_package(pkg):
            kept_packages.append(pkg)
            if isinstance(pkg.get("SPDXID"), str):
                kept_ids.add(pkg["SPDXID"])
        elif is_os_spdx_package(pkg):
            kept_packages.append(pkg)
            os_count += 1
            if isinstance(pkg.get("SPDXID"), str):
                kept_ids.add(pkg["SPDXID"])
        else:
            non_os_count += 1

    file_ids = {
        str(f["SPDXID"])
        for f in (sbom.get("files") or [])
        if isinstance(f, dict) and isinstance(f.get("SPDXID"), str)
    }
    valid_ids = kept_ids | file_ids | {"SPDXRef-DOCUMENT", "NONE", "NOASSERTION"}

    filtered = dict(sbom)
    filtered["packages"] = kept_packages
    if "relationships" in sbom and isinstance(sbom["relationships"], list):
        filtered["relationships"] = [
            rel
            for rel in sbom["relationships"]
            if isinstance(rel, dict)
            and rel.get("spdxElementId") in valid_ids
            and rel.get("relatedSpdxElement") in valid_ids
        ]
    return filtered, os_count, non_os_count


def is_os_grype_artifact(artifact: dict[str, Any]) -> bool:
    """Return True if a Grype match artifact is an OS package (fail-closed if untyped)."""
    purl = str(artifact.get("purl") or "")
    atype = str(artifact.get("type") or "")
    if purl:
        return is_os_purl(purl)
    if atype:
        if atype.lower() in OS_ARTIFACT_TYPES:
            return True
        if atype.lower() == "binary" and str(artifact.get("name") or "") == "busybox":
            return True
        return False
    # Fail closed if neither type nor PURL is populated on the artifact.
    return True


def sbom_package_purls(sbom: dict[str, Any]) -> dict[str, list[str]]:
    """Map OS package names in an SPDX SBOM to sorted versionless PURLs."""
    mapping: dict[str, set[str]] = {}
    for pkg in sbom.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        spdx_name = pkg.get("name")
        for ref in pkg.get("externalRefs") or []:
            if not isinstance(ref, dict) or ref.get("referenceType") != "purl":
                continue
            locator = ref.get("referenceLocator")
            if not isinstance(locator, str) or not is_os_purl(locator):
                continue
            base = strip_purl_version(locator)
            names = {purl_package_name(base)}
            if isinstance(spdx_name, str) and spdx_name:
                names.add(spdx_name)
            for name in names:
                mapping.setdefault(name, set()).add(base)
    return {name: sorted(purls) for name, purls in mapping.items()}


def render_openvex(
    *,
    image: str,
    sbom: dict[str, Any],
    entries: list[dict[str, Any]],
    today: datetime.date,
) -> tuple[dict[str, Any] | None, int, list[dict[str, Any]]]:
    """Build an OpenVEX v0.2.0 document for active unexpired entries on image."""
    purls_by_pkg = sbom_package_purls(sbom)
    statements: list[dict[str, Any]] = []
    expired_entries: list[dict[str, Any]] = []

    for entry in entries:
        if entry["image"] != image:
            continue
        if today > entry["expires_date"]:
            expired_entries.append(entry)
            continue
        matched_purls = purls_by_pkg.get(entry["package"], [])
        if not matched_purls:
            continue
        statements.append({
            "vulnerability": {"name": entry["vulnerability"]},
            "products": [{"@id": purl} for purl in matched_purls],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
            "impact_statement": f"{entry['reason']} (expires {entry['expires']}, {entry['issue']})",
        })

    if not statements:
        return None, len(expired_entries), expired_entries

    doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://codewire.sh/openvex/{image}/{today.isoformat()}",
        "author": "Codewire",
        "timestamp": f"{today.isoformat()}T00:00:00Z",
        "version": 1,
        "statements": statements,
    }
    return doc, len(expired_entries), expired_entries


def severity_key(sev: str) -> int:
    return SEVERITY_ORDER.get(sev, 99)


def extract_finding(match: dict[str, Any]) -> dict[str, Any]:
    vuln = match.get("vulnerability") or {}
    artifact = match.get("artifact") or {}
    fix = vuln.get("fix") or {}
    versions = [str(v) for v in (fix.get("versions") or []) if v]
    return {
        "vulnerability": str(vuln.get("id") or "unknown"),
        "severity": str(vuln.get("severity") or "Unknown"),
        "package": str(artifact.get("name") or "unknown"),
        "package_type": str(artifact.get("type") or "unknown"),
        "installed_version": str(artifact.get("version") or "unknown"),
        "fix_state": str(fix.get("state") or "unknown"),
        "fixed_versions": versions,
        "is_os_package": is_os_grype_artifact(artifact),
    }


def build_report(
    *,
    family: str,
    image: str,
    scanner_revision: str,
    grype_data: dict[str, Any],
    entries: list[dict[str, Any]],
    today: datetime.date,
) -> dict[str, Any]:
    db_built = (
        ((grype_data.get("descriptor") or {}).get("db") or {}).get("status") or {}
    ).get("built")

    active_by_key = {
        (e["vulnerability"], e["package"]): e
        for e in entries
        if e["image"] == family and today <= e["expires_date"]
    }

    fixable_seen: set[tuple[str, str, str]] = set()
    unfixed_seen: set[tuple[str, str, str]] = set()
    excepted_seen: set[tuple[str, str, str]] = set()
    non_os_seen: set[tuple[str, str, str, str]] = set()

    fixable_high_or_critical: list[dict[str, Any]] = []
    unfixed: list[dict[str, Any]] = []
    excepted: list[dict[str, Any]] = []
    non_os_informational: list[dict[str, Any]] = []

    for match in grype_data.get("matches") or []:
        if not isinstance(match, dict):
            continue
        item = extract_finding(match)
        if not item["is_os_package"]:
            non_os_key = (
                item["vulnerability"],
                item["package_type"],
                item["package"],
                item["installed_version"],
            )
            if item["fix_state"] == "fixed" and item["severity"] in GATE_SEVERITIES and non_os_key not in non_os_seen:
                non_os_seen.add(non_os_key)
                non_os_informational.append({
                    "vulnerability": item["vulnerability"],
                    "severity": item["severity"],
                    "package_type": item["package_type"],
                    "package": item["package"],
                    "installed_version": item["installed_version"],
                    "fixed_versions": item["fixed_versions"],
                })
            continue
        dedupe_key = (item["vulnerability"], item["package"], item["installed_version"])
        if item["fix_state"] == "fixed":
            if item["severity"] in GATE_SEVERITIES and dedupe_key not in fixable_seen:
                fixable_seen.add(dedupe_key)
                fixable_high_or_critical.append({
                    "vulnerability": item["vulnerability"],
                    "severity": item["severity"],
                    "package": item["package"],
                    "installed_version": item["installed_version"],
                    "fixed_versions": item["fixed_versions"],
                })
        elif dedupe_key not in unfixed_seen:
            unfixed_seen.add(dedupe_key)
            unfixed.append({
                "vulnerability": item["vulnerability"],
                "severity": item["severity"],
                "package": item["package"],
                "installed_version": item["installed_version"],
                "fix_state": item["fix_state"],
            })

    for match in grype_data.get("ignoredMatches") or []:
        if not isinstance(match, dict):
            continue
        item = extract_finding(match)
        if not item["is_os_package"]:
            continue
        dedupe_key = (item["vulnerability"], item["package"], item["installed_version"])
        if item["fix_state"] == "fixed" and item["severity"] in GATE_SEVERITIES and dedupe_key not in excepted_seen:
            excepted_seen.add(dedupe_key)
            exc = active_by_key.get((item["vulnerability"], item["package"]))
            excepted.append({
                "vulnerability": item["vulnerability"],
                "severity": item["severity"],
                "package": item["package"],
                "installed_version": item["installed_version"],
                "fixed_versions": item["fixed_versions"],
                "expires": exc["expires"] if exc else None,
                "issue": exc["issue"] if exc else None,
            })

    sort_fn = lambda row: (severity_key(row["severity"]), row["package"], row["vulnerability"], row["installed_version"])
    fixable_high_or_critical.sort(key=sort_fn)
    excepted.sort(key=sort_fn)
    unfixed.sort(key=sort_fn)
    non_os_informational.sort(key=sort_fn)

    return {
        "family": family,
        "image": image,
        "scanner_revision": scanner_revision,
        "db_built": db_built,
        "fixable_high_or_critical": fixable_high_or_critical,
        "excepted": excepted,
        "unfixed": unfixed,
        "non_os_informational": non_os_informational,
    }


def format_markdown_summary(report_data: dict[str, Any]) -> str:
    family = report_data["family"]
    image = report_data["image"]
    fixable = report_data["fixable_high_or_critical"]
    excepted = report_data["excepted"]
    unfixed = report_data["unfixed"]
    non_os = report_data.get("non_os_informational") or []
    db_built = report_data.get("db_built") or "unknown"

    lines = [
        f"### OS-package scan: `{family}`",
        "",
        f"- Image: `{image}`",
        f"- Scanner: `{report_data['scanner_revision']}` (DB built: `{db_built}`)",
        f"- Fixable High/Critical (OS): **{len(fixable)}** | Excepted: **{len(excepted)}** | Unfixed (OS, informational): **{len(unfixed)}** | Non-OS (informational): **{len(non_os)}**",
        "",
    ]

    if fixable:
        lines.extend([
            "#### Fixable High / Critical OS-package findings (blocking)",
            "",
            "| Severity | Vulnerability | Package | Installed | Fixed in |",
            "| --- | --- | --- | --- | --- |",
        ])
        for row in fixable:
            fixed_in = ", ".join(row["fixed_versions"]) or "unknown"
            lines.append(
                f"| {row['severity']} | {row['vulnerability']} | `{row['package']}` | `{row['installed_version']}` | `{fixed_in}` |"
            )
        lines.append("")

    if excepted:
        lines.extend([
            "#### Reviewed exceptions applied",
            "",
            "| Severity | Vulnerability | Package | Installed | Expires | Issue |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for row in excepted:
            lines.append(
                f"| {row['severity']} | {row['vulnerability']} | `{row['package']}` | `{row['installed_version']}` | `{row.get('expires') or ''}` | {row.get('issue') or ''} |"
            )
        lines.append("")

    if unfixed:
        lines.extend([
            "#### Unfixed OS-package findings (informational, non-blocking)",
            "",
            "| Severity | Vulnerability | Package | Installed | State |",
            "| --- | --- | --- | --- | --- |",
        ])
        for row in unfixed:
            lines.append(
                f"| {row['severity']} | {row['vulnerability']} | `{row['package']}` | `{row['installed_version']}` | `{row['fix_state']}` |"
            )
        lines.append("")

    if non_os:
        # Group non-OS findings by (package_type, package, installed_version) to
        # keep GITHUB_STEP_SUMMARY readable even for large guest-kernel or
        # developer-workspace tool inventories while full per-CVE rows remain in
        # the uploaded JSON artifact.
        grouped: dict[tuple[str, str, str], dict[str, int]] = {}
        for row in non_os:
            key = (row["package_type"], row["package"], row["installed_version"])
            bucket = grouped.setdefault(key, {"Critical": 0, "High": 0})
            bucket[row["severity"]] = bucket.get(row["severity"], 0) + 1
        lines.extend([
            "#### Non-OS fixable High / Critical findings (informational, out of OS-package gate scope)",
            "",
            "| Type | Package | Installed | Critical | High |",
            "| --- | --- | --- | --- | --- |",
        ])
        for (ptype, pkg, ver), counts in sorted(grouped.items()):
            lines.append(
                f"| `{ptype}` | `{pkg}` | `{ver}` | {counts.get('Critical', 0)} | {counts.get('High', 0)} |"
            )
        lines.append("")

    return "\n".join(lines)


def cmd_validate(args: argparse.Namespace) -> int:
    today = parse_today(args.today)
    doc = load_regular_json(Path(args.exceptions), "exceptions file")
    entries, failures = validate_exceptions(doc, today, fail_on_expired=args.fail_on_expired, source=args.exceptions)
    if failures:
        for msg in failures:
            print(f"[image-os-scan-policy] ERROR: {msg}", file=sys.stderr)
        return 1
    print(f"valid=true entries={len(entries)}")
    return 0


def cmd_filter_os_sbom(args: argparse.Namespace) -> int:
    sbom = load_regular_json(Path(args.sbom), "SBOM")
    if not isinstance(sbom, dict) or not str(sbom.get("spdxVersion", "")).startswith("SPDX-"):
        print("[image-os-scan-policy] ERROR: SBOM is not an SPDX document", file=sys.stderr)
        return 1
    filtered, os_count, non_os_count = filter_os_sbom(sbom)
    out_path = Path(args.output)
    if out_path.is_symlink():
        print(f"[image-os-scan-policy] ERROR: output path must not be a symlink: {out_path}", file=sys.stderr)
        return 1
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(filtered, indent=2) + "\n", encoding="utf-8")
    print(f"os_packages={os_count} non_os_packages={non_os_count}")
    return 0


def cmd_render_vex(args: argparse.Namespace) -> int:
    if args.image not in KNOWN_IMAGES:
        print(f"[image-os-scan-policy] ERROR: unknown image family {args.image!r}", file=sys.stderr)
        return 1
    today = parse_today(args.today)
    doc = load_regular_json(Path(args.exceptions), "exceptions file")
    entries, failures = validate_exceptions(doc, today, fail_on_expired=False, source=args.exceptions)
    if failures:
        for msg in failures:
            print(f"[image-os-scan-policy] ERROR: {msg}", file=sys.stderr)
        return 1

    sbom = load_regular_json(Path(args.sbom), "SBOM")
    if not isinstance(sbom, dict) or not str(sbom.get("spdxVersion", "")).startswith("SPDX-"):
        print("[image-os-scan-policy] ERROR: SBOM is not an SPDX document", file=sys.stderr)
        return 1

    vex_doc, expired_count, expired_entries = render_openvex(
        image=args.image, sbom=sbom, entries=entries, today=today
    )
    for exc in expired_entries:
        print(
            f"[image-os-scan-policy] EXPIRED exception ignored for {exc['image']}/{exc['package']} "
            f"{exc['vulnerability']} (expired {exc['expires']}, {exc['issue']})",
            file=sys.stderr,
        )

    out_path = Path(args.output)
    if vex_doc is None:
        if out_path.exists():
            out_path.unlink()
        print(f"statements=0 expired={expired_count}")
        return 0

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(vex_doc, indent=2) + "\n", encoding="utf-8")
    print(f"statements={len(vex_doc['statements'])} expired={expired_count}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    today = parse_today(args.today)
    doc = load_regular_json(Path(args.exceptions), "exceptions file")
    entries, failures = validate_exceptions(doc, today, fail_on_expired=False, source=args.exceptions)
    if failures:
        for msg in failures:
            print(f"[image-os-scan-policy] ERROR: {msg}", file=sys.stderr)
        return 1

    grype_data = load_regular_json(Path(args.grype_json), "Grype JSON report")
    if not isinstance(grype_data, dict):
        print("[image-os-scan-policy] ERROR: Grype report is not a JSON object", file=sys.stderr)
        return 1

    report_data = build_report(
        family=args.family,
        image=args.image,
        scanner_revision=args.scanner_rev,
        grype_data=grype_data,
        entries=entries,
        today=today,
    )
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report_data, indent=2) + "\n", encoding="utf-8")

    for row in report_data["fixable_high_or_critical"]:
        fixed_in = ", ".join(row["fixed_versions"]) or "unknown"
        print(
            f"[scan-runtime-image-os] FAIL {args.family} ({args.image}): "
            f"{row['severity']} {row['vulnerability']} in {row['package']} {row['installed_version']} "
            f"(fixed in: {fixed_in})",
            file=sys.stderr,
        )

    print(
        f"[scan-runtime-image-os] {args.family} ({args.image}): "
        f"fixable_high_or_critical={len(report_data['fixable_high_or_critical'])} "
        f"excepted={len(report_data['excepted'])} "
        f"unfixed={len(report_data['unfixed'])} "
        f"non_os_informational={len(report_data['non_os_informational'])}"
    )

    if args.summary:
        summary_path = Path(args.summary)
        summary_md = format_markdown_summary(report_data)
        with summary_path.open("a", encoding="utf-8") as handle:
            handle.write(summary_md)
            if not summary_md.endswith("\n"):
                handle.write("\n")

    return 0


def cmd_write_pass_receipt(args: argparse.Namespace) -> int:
    if args.family not in KNOWN_IMAGES:
        raise ValueError(f"unknown image family {args.family!r}")
    if not DIGEST_REF_RE.match(args.image):
        raise ValueError(f"image is not an exact digest reference: {args.image!r}")
    if not SCANNER_REV_RE.match(args.scanner_rev):
        raise ValueError(f"scanner revision must be 40 lowercase hex chars: {args.scanner_rev!r}")
    now = parse_now(args.now)
    report_data = load_regular_json(Path(args.findings), "findings report")
    if not isinstance(report_data, dict):
        raise ValueError("findings report must be a JSON object")
    if report_data.get("family") != args.family:
        raise ValueError(f"findings family {report_data.get('family')!r} != {args.family!r}")
    if report_data.get("image") != args.image:
        raise ValueError(f"findings image {report_data.get('image')!r} != {args.image!r}")
    if report_data.get("scanner_revision") != args.scanner_rev:
        raise ValueError(
            f"findings scanner_revision {report_data.get('scanner_revision')!r} != {args.scanner_rev!r}"
        )
    fixable = report_data.get("fixable_high_or_critical")
    if not isinstance(fixable, list) or len(fixable) != 0:
        raise ValueError(
            f"cannot emit pass receipt: findings report still has {len(fixable) if isinstance(fixable, list) else 'invalid'} "
            "fixable High/Critical findings"
        )
    db_built = validate_db_built_freshness(report_data.get("db_built"), now)
    receipt = {
        "schema_version": 1,
        "status": "pass",
        "family": args.family,
        "image": args.image,
        "scanner_revision": args.scanner_rev,
        "db_built": db_built,
    }
    out_path = Path(args.output)
    if out_path.is_symlink():
        raise ValueError(f"pass receipt output path must not be a symlink: {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"status=pass scanner_revision={args.scanner_rev} db_built={db_built}")
    return 0


def cmd_verify_pass_receipt(args: argparse.Namespace) -> int:
    now = parse_now(args.now)
    doc = load_regular_json(Path(args.receipt), "pass receipt")
    scanner_rev, db_built = validate_pass_receipt_doc(
        doc,
        expected_family=args.family,
        expected_image=args.image,
        expected_scanner_rev=args.scanner_rev,
        now=now,
    )
    print(f"scanner_revision={scanner_rev}")
    print(f"db_built={db_built}")
    return 0


def run_self_test() -> int:
    today = datetime.date(2026, 12, 6)
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [
            {
                "name": "openssl",
                "versionInfo": "3.0.17-1~deb12u2",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:deb/debian/openssl@3.0.17-1~deb12u2?arch=amd64&distro=debian-12",
                    }
                ],
            },
            {
                "name": "zlib1g",
                "SPDXID": "SPDXRef-Package-deb-zlib1g",
                "versionInfo": "1:1.2.13.dfsg-1",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&distro=debian-12",
                    }
                ],
            },
            {
                "name": "linux-kernel",
                "SPDXID": "SPDXRef-Package-linux-kernel",
                "versionInfo": "6.18.48-codewire5",
                "externalRefs": [],
            },
            {
                "name": "golang.org/x/net",
                "SPDXID": "SPDXRef-Package-go-net",
                "versionInfo": "v0.55.0",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:golang/golang.org/x/net@v0.55.0",
                    }
                ],
            },
            {
                "name": "busybox",
                "SPDXID": "SPDXRef-Package-busybox",
                "versionInfo": "1.36.1",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:generic/busybox@1.36.1",
                    }
                ],
            },
        ],
    }

    filtered_sbom, os_pkg_count, non_os_pkg_count = filter_os_sbom(sbom)
    assert os_pkg_count == 3, f"expected 3 OS packages (openssl, zlib1g, busybox), got {os_pkg_count}"
    assert non_os_pkg_count == 2, f"expected 2 non-OS packages (linux-kernel, golang.org/x/net), got {non_os_pkg_count}"
    kept_names = {p["name"] for p in filtered_sbom["packages"]}
    assert kept_names == {"openssl", "zlib1g", "busybox"}, kept_names

    entries_doc = {
        "schema_version": 1,
        "exceptions": [
            {
                "vulnerability": "CVE-2025-15467",
                "image": "egress",
                "package": "openssl",
                "reason": "Mitigated while Debian rebuild completes.",
                "expires": "2027-01-15",
                "issue": "#5402",
            },
            {
                "vulnerability": "CVE-2025-99999",
                "image": "egress",
                "package": "openssl",
                "reason": "Expired exception must not be emitted.",
                "expires": "2026-12-05",
                "issue": "#5402",
            },
            {
                "vulnerability": "CVE-2025-88888",
                "image": "pod-runtime",
                "package": "openssl",
                "reason": "Exception for another image must not apply to egress.",
                "expires": "2027-01-15",
                "issue": "#5402",
            },
        ],
    }

    parsed, failures = validate_exceptions(entries_doc, today, fail_on_expired=False)
    assert not failures, f"unexpected validation failures: {failures}"
    vex, expired_count, _ = render_openvex(image="egress", sbom=sbom, entries=parsed, today=today)
    assert vex is not None, "expected OpenVEX doc for unexpired egress entry"
    assert expired_count == 1, f"expected 1 expired entry, got {expired_count}"
    assert len(vex["statements"]) == 1, vex["statements"]
    stmt = vex["statements"][0]
    assert stmt["vulnerability"]["name"] == "CVE-2025-15467"
    assert stmt["products"] == [{"@id": "pkg:deb/debian/openssl"}]
    assert stmt["status"] == "not_affected"

    # When today passes expiry, zero VEX statements are emitted.
    later = datetime.date(2027, 1, 16)
    vex_expired, expired_later, _ = render_openvex(image="egress", sbom=sbom, entries=parsed, today=later)
    assert vex_expired is None, "expired exceptions must not emit an OpenVEX document"
    assert expired_later == 2, f"expected 2 expired entries on {later}, got {expired_later}"

    grype_payload = {
        "descriptor": {"db": {"status": {"built": "2026-12-06T06:20:04Z"}}},
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2025-99999",
                    "severity": "Critical",
                    "fix": {"state": "fixed", "versions": ["3.0.18-1~deb12u2"]},
                },
                "artifact": {"name": "openssl", "version": "3.0.17-1~deb12u2"},
            },
            {
                "vulnerability": {
                    "id": "CVE-2026-107496",
                    "severity": "High",
                    "fix": {"state": "not-fixed", "versions": []},
                },
                "artifact": {"name": "openssl", "version": "3.0.17-1~deb12u2"},
            },
            {
                "vulnerability": {
                    "id": "CVE-2026-00001",
                    "severity": "Medium",
                    "fix": {"state": "fixed", "versions": ["1.2.14"]},
                },
                "artifact": {
                    "name": "zlib1g",
                    "type": "deb",
                    "version": "1:1.2.13.dfsg-1",
                    "purl": "pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&distro=debian-12",
                },
            },
            {
                "vulnerability": {
                    "id": "CVE-2026-98432",
                    "severity": "Critical",
                    "fix": {"state": "fixed", "versions": ["6.18.56"]},
                },
                "artifact": {
                    "name": "linux-kernel",
                    "type": "UnknownPackage",
                    "version": "6.18.48-codewire5",
                },
            },
            {
                "vulnerability": {
                    "id": "GO-2026-6612",
                    "severity": "Critical",
                    "fix": {"state": "fixed", "versions": ["0.60.0"]},
                },
                "artifact": {
                    "name": "golang.org/x/net",
                    "type": "go-module",
                    "version": "v0.55.0",
                    "purl": "pkg:golang/golang.org/x/net@v0.55.0",
                },
            },
        ],
        "ignoredMatches": [
            {
                "vulnerability": {
                    "id": "CVE-2025-15467",
                    "severity": "Critical",
                    "fix": {"state": "fixed", "versions": ["3.0.18-1~deb12u2"]},
                },
                "artifact": {"name": "openssl", "version": "3.0.17-1~deb12u2"},
            }
        ],
    }

    report = build_report(
        family="egress",
        image="registry.example.com/codewire/egress@sha256:" + "1" * 64,
        scanner_revision="47a53e3035dbbd040f3249bd2ac858617a7c8fd7",
        grype_data=grype_payload,
        entries=parsed,
        today=today,
    )
    assert len(report["fixable_high_or_critical"]) == 1
    assert report["fixable_high_or_critical"][0]["vulnerability"] == "CVE-2025-99999"
    assert report["fixable_high_or_critical"][0]["fixed_versions"] == ["3.0.18-1~deb12u2"]
    assert len(report["excepted"]) == 1
    assert report["excepted"][0]["expires"] == "2027-01-15"
    assert report["excepted"][0]["issue"] == "#5402"
    assert len(report["unfixed"]) == 1
    assert report["unfixed"][0]["vulnerability"] == "CVE-2026-107496"
    assert report["unfixed"][0]["fix_state"] == "not-fixed"
    assert len(report["non_os_informational"]) == 2
    assert {r["package"] for r in report["non_os_informational"]} == {"linux-kernel", "golang.org/x/net"}

    md = format_markdown_summary(report)
    assert "CVE-2025-99999" in md and "3.0.18-1~deb12u2" in md
    assert "CVE-2025-15467" in md and "2027-01-15" in md
    assert "CVE-2026-107496" in md and "not-fixed" in md
    assert "linux-kernel" in md and "golang.org/x/net" in md

    with tempfile.TemporaryDirectory(prefix="image-os-scan-policy-test.") as tmp:
        tmp_path = Path(tmp)
        exc_file = tmp_path / "exceptions.json"
        sbom_file = tmp_path / "sbom.spdx.json"
        vex_file = tmp_path / "out.openvex.json"
        exc_file.write_text(json.dumps(entries_doc), encoding="utf-8")
        sbom_file.write_text(json.dumps(sbom), encoding="utf-8")
        rc = cmd_render_vex(argparse.Namespace(
            image="egress",
            sbom=str(sbom_file),
            exceptions=str(exc_file),
            output=str(vex_file),
            today="2026-12-06",
        ))
        assert rc == 0 and vex_file.is_file()

        # Pass receipt creation and validation: fails when fixable High/Critical exist,
        # passes when fixable_high_or_critical is empty and DB timestamp is fresh (<= 120h),
        # and fails when DB timestamp is stale (> 120h) or scanner/image mismatches.
        now = datetime.datetime(2026, 12, 6, 15, 0, 0, tzinfo=datetime.timezone.utc)
        bad_findings = tmp_path / "bad-findings.json"
        bad_findings.write_text(json.dumps(report), encoding="utf-8")
        pass_receipt_path = tmp_path / "pass.json"
        try:
            cmd_write_pass_receipt(argparse.Namespace(
                family="egress",
                image=report["image"],
                scanner_rev=report["scanner_revision"],
                findings=str(bad_findings),
                output=str(pass_receipt_path),
                now="2026-12-06T15:00:00Z",
            ))
            raise AssertionError("expected write-pass-receipt to reject fixable findings")
        except ValueError:
            pass
        assert not pass_receipt_path.exists()

        clean_report = dict(report)
        clean_report["fixable_high_or_critical"] = []
        clean_findings = tmp_path / "clean-findings.json"
        clean_findings.write_text(json.dumps(clean_report), encoding="utf-8")
        assert cmd_write_pass_receipt(argparse.Namespace(
            family="egress",
            image=report["image"],
            scanner_rev=report["scanner_revision"],
            findings=str(clean_findings),
            output=str(pass_receipt_path),
            now="2026-12-06T15:00:00Z",
        )) == 0
        assert pass_receipt_path.is_file()
        loaded_receipt = json.loads(pass_receipt_path.read_text(encoding="utf-8"))
        rev, built = validate_pass_receipt_doc(
            loaded_receipt,
            expected_family="egress",
            expected_image=report["image"],
            expected_scanner_rev=report["scanner_revision"],
            now=now,
        )
        assert rev == report["scanner_revision"] and built == "2026-12-06T06:20:04Z"

        # Stale DB (> 120h) must fail closed.
        stale_now = datetime.datetime(2026, 12, 12, 0, 0, 0, tzinfo=datetime.timezone.utc)
        try:
            validate_pass_receipt_doc(
                loaded_receipt,
                expected_family="egress",
                expected_image=report["image"],
                expected_scanner_rev=report["scanner_revision"],
                now=stale_now,
            )
            raise AssertionError("expected stale DB timestamp to be rejected")
        except ValueError:
            pass

        # Mismatched scanner revision must fail closed.
        try:
            validate_pass_receipt_doc(
                loaded_receipt,
                expected_family="egress",
                expected_image=report["image"],
                expected_scanner_rev="0" * 40,
                now=now,
            )
            raise AssertionError("expected mismatched scanner revision to be rejected")
        except ValueError:
            pass

    print("[image-os-scan-policy] self-test passed")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OS-package image scan policy helper")
    parser.add_argument("--self-test", action="store_true", help="Run offline self-tests")
    subparsers = parser.add_subparsers(dest="command")

    validate_p = subparsers.add_parser("validate")
    validate_p.add_argument("--exceptions", required=True)
    validate_p.add_argument("--today")
    validate_p.add_argument("--fail-on-expired", action="store_true")
    validate_p.set_defaults(func=cmd_validate)

    filter_p = subparsers.add_parser("filter-os-sbom")
    filter_p.add_argument("--sbom", required=True)
    filter_p.add_argument("--output", required=True)
    filter_p.set_defaults(func=cmd_filter_os_sbom)

    vex_p = subparsers.add_parser("render-vex")
    vex_p.add_argument("--image", required=True)
    vex_p.add_argument("--sbom", required=True)
    vex_p.add_argument("--exceptions", required=True)
    vex_p.add_argument("--output", required=True)
    vex_p.add_argument("--today")
    vex_p.set_defaults(func=cmd_render_vex)

    report_p = subparsers.add_parser("report")
    report_p.add_argument("--family", required=True)
    report_p.add_argument("--image", required=True)
    report_p.add_argument("--scanner-rev", required=True)
    report_p.add_argument("--grype-json", required=True)
    report_p.add_argument("--exceptions", required=True)
    report_p.add_argument("--output", required=True)
    report_p.add_argument("--summary", default="")
    report_p.add_argument("--today")
    report_p.set_defaults(func=cmd_report)

    write_pass_p = subparsers.add_parser("write-pass-receipt")
    write_pass_p.add_argument("--family", required=True)
    write_pass_p.add_argument("--image", required=True)
    write_pass_p.add_argument("--scanner-rev", required=True)
    write_pass_p.add_argument("--findings", required=True)
    write_pass_p.add_argument("--output", required=True)
    write_pass_p.add_argument("--now")
    write_pass_p.set_defaults(func=cmd_write_pass_receipt)

    verify_pass_p = subparsers.add_parser("verify-pass-receipt")
    verify_pass_p.add_argument("--family", required=True)
    verify_pass_p.add_argument("--image", required=True)
    verify_pass_p.add_argument("--scanner-rev", required=True)
    verify_pass_p.add_argument("--receipt", required=True)
    verify_pass_p.add_argument("--now")
    verify_pass_p.set_defaults(func=cmd_verify_pass_receipt)

    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not getattr(args, "func", None):
        parser.print_help(sys.stderr)
        return 2
    try:
        return args.func(args)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"[image-os-scan-policy] ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
