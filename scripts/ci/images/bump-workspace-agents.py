#!/usr/bin/env python3
"""Check and bump pinned workspace coding agents in images/workspace/agents.

Queries the npm registry for the latest version of each explicitly tracked
coding agent in images/workspace/agents/package.json, refreshes
images/workspace/agents/package-lock.json with lifecycle scripts disabled,
keeps allowScripts strictly default-deny (updating exact version pins only for
the explicitly approved installer packages), and runs the repository JS
supply-chain audit and osv-scanner before succeeding.

Commands:
  check [--packages P,...] [--registry-url URL]
      Inspect npm latest versions without modifying files; print JSON summary.
  apply [--packages P,...] [--set PKG=VER ...] [--registry-url URL]
        [--skip-osv] [--osv-offline] [--skip-audit] [--summary-out PATH]
      Update package.json, package-lock.json, allowScripts, and (when moved)
      crates/codewire-daemon/fixtures/agent-formats/manifest.json, then verify
      lockfile invariants, JS supply-chain audit, and osv-scanner.
  verify [--allow-test-registry]
      Verify package.json, allowScripts, and package-lock.json invariants
      offline without contacting the registry.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
AGENTS_DIR = Path("images/workspace/agents")
AGENT_FORMATS_MANIFEST = Path("crates/codewire-daemon/fixtures/agent-formats/manifest.json")
AUDIT_SCRIPT = Path("scripts/checks/security/audit-js-supply-chain.sh")

DEFAULT_REGISTRY_URL = "https://registry.npmjs.org"
MAX_REGISTRY_BYTES = 2 * 1024 * 1024

# Exact set of workspace coding-agent packages managed by this tool.
MANAGED_AGENTS = (
    "@anthropic-ai/claude-code",
    "@earendil-works/pi-coding-agent",
    "@earendil-works/pi-durable",
    "@google/gemini-cli",
    "@moonshot-ai/kimi-code",
    "@openai/codex",
    "@sourcegraph/amp",
)

# Strict lifecycle-script allowlist: only these two packages may ever have
# allowScripts set to true, and only pinned to their exact resolved version.
APPROVED_ALLOW_SCRIPTS = (
    "@ampcode/cli",
    "@anthropic-ai/claude-code",
)

VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
NPM_TARBALL_RE = re.compile(r"^https://registry\.npmjs\.org/\S+\.tgz$")
TEST_TARBALL_RE = re.compile(r"^https?://(?:127\.0\.0\.1|localhost)(?::[0-9]+)?/\S+\.tgz$")


class BumpError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BumpError(message)


def validate_registry_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme == "https":
        require(host == "registry.npmjs.org",
                f"unsupported HTTPS npm registry host: {host!r}")
    elif parsed.scheme == "http":
        require(host in ("127.0.0.1", "localhost"),
                f"HTTP registry is only allowed for loopback tests, got {host!r}")
    else:
        raise BumpError(f"unsupported registry URL scheme: {parsed.scheme!r}")
    return url.rstrip("/")


def is_loopback_registry(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme == "http" and (parsed.hostname or "") in ("127.0.0.1", "localhost")


def fetch_latest_version(package: str, registry_url: str, timeout: float = 30.0) -> str:
    """Query `<registry>/<pkg>/latest` and return the validated exact version."""
    base = validate_registry_url(registry_url)
    encoded = urllib.parse.quote(package, safe="@")
    url = f"{base}/{encoded}/latest"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            require(resp.status == 200, f"registry returned HTTP {resp.status} for {package}")
            raw = resp.read(MAX_REGISTRY_BYTES + 1)
            require(len(raw) <= MAX_REGISTRY_BYTES,
                    f"registry response for {package} exceeded {MAX_REGISTRY_BYTES} bytes")
    except urllib.error.HTTPError as error:
        raise BumpError(f"registry returned HTTP {error.code} for {package}") from None
    except urllib.error.URLError as error:
        raise BumpError(f"registry request for {package} failed: {error.reason}") from None

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BumpError(f"malformed registry JSON for {package}: {error}") from None

    require(isinstance(payload, dict), f"registry payload for {package} is not a JSON object")
    require(payload.get("name") == package,
            f"registry payload name {payload.get('name')!r} does not match {package!r}")
    version = payload.get("version")
    require(isinstance(version, str) and bool(VERSION_RE.match(version)),
            f"registry latest version for {package} is not an exact version: {version!r}")
    return version


def split_allow_script_key(spec: str) -> tuple[str, str | None]:
    """Split an allowScripts key into (package_name, optional_version)."""
    if spec.startswith("@"):
        slash = spec.find("/")
        require(slash > 1, f"malformed scoped allowScripts key: {spec!r}")
        at = spec.find("@", slash + 1)
        if at == -1:
            return spec, None
        return spec[:at], spec[at + 1:]
    if "@" in spec:
        name, _, version = spec.partition("@")
        return name, version
    return spec, None


def validate_manifest(manifest: dict) -> dict[str, str]:
    """Validate dependencies and strict allowScripts policy in package.json."""
    require(isinstance(manifest, dict), "package.json must be a JSON object")
    deps = manifest.get("dependencies")
    require(isinstance(deps, dict), "package.json is missing dependencies")
    require(tuple(sorted(deps)) == MANAGED_AGENTS,
            f"package.json dependencies {sorted(deps)} do not match managed agents {list(MANAGED_AGENTS)}")
    for pkg, version in deps.items():
        require(isinstance(version, str) and bool(VERSION_RE.match(version)),
                f"dependency {pkg} version {version!r} is not an exact version")

    allow_scripts = manifest.get("allowScripts")
    require(isinstance(allow_scripts, dict), "package.json is missing allowScripts")
    approved_seen: set[str] = set()
    for spec, allowed in allow_scripts.items():
        require(isinstance(spec, str) and bool(spec), "allowScripts contains a non-string key")
        require(isinstance(allowed, bool), f"allowScripts[{spec!r}] must be a boolean")
        name, version = split_allow_script_key(spec)
        if allowed:
            require(name in APPROVED_ALLOW_SCRIPTS,
                    f"allowScripts admits unapproved package {spec!r}; only {list(APPROVED_ALLOW_SCRIPTS)} may be true")
            require(version is not None and bool(VERSION_RE.match(version)),
                    f"allowScripts entry {spec!r} must pin an exact version")
            require(name not in approved_seen,
                    f"allowScripts admits {name} more than once")
            approved_seen.add(name)

    require(approved_seen == set(APPROVED_ALLOW_SCRIPTS),
            f"allowScripts must admit exactly {list(APPROVED_ALLOW_SCRIPTS)}, got {sorted(approved_seen)}")
    return dict(deps)


def validate_lockfile(manifest: dict, lock: dict, *, allow_test_registry: bool = False) -> None:
    """Validate package-lock.json integrity, registry pinning, and allowScripts parity."""
    deps = validate_manifest(manifest)
    require(isinstance(lock, dict), "package-lock.json must be a JSON object")
    require(lock.get("lockfileVersion") == 3,
            f"expected lockfileVersion 3, got {lock.get('lockfileVersion')!r}")
    packages = lock.get("packages")
    require(isinstance(packages, dict) and "" in packages,
            "package-lock.json is missing root packages entry")
    root_entry = packages[""]
    require(isinstance(root_entry, dict) and root_entry.get("dependencies") == deps,
            "package-lock.json root dependencies do not match package.json")

    tarball_re = TEST_TARBALL_RE if allow_test_registry else NPM_TARBALL_RE
    for path, entry in packages.items():
        if not path:
            continue
        require(isinstance(entry, dict), f"lockfile entry {path!r} is malformed")
        require(not entry.get("link"), f"lockfile entry {path!r} must not be a symlink/link")
        resolved = entry.get("resolved")
        integrity = entry.get("integrity")
        require(isinstance(resolved, str) and bool(tarball_re.match(resolved)),
                f"lockfile entry {path!r} has non-registry resolved URL: {resolved!r}")
        require(isinstance(integrity, str) and integrity.startswith("sha512-"),
                f"lockfile entry {path!r} is missing sha512 integrity")

    for pkg, version in deps.items():
        entry = packages.get(f"node_modules/{pkg}")
        require(isinstance(entry, dict) and entry.get("version") == version,
                f"lockfile node_modules/{pkg} does not match pinned version {version}")

    allow_scripts = manifest["allowScripts"]
    for approved_pkg in APPROVED_ALLOW_SCRIPTS:
        entry = packages.get(f"node_modules/{approved_pkg}")
        require(isinstance(entry, dict) and isinstance(entry.get("version"), str),
                f"lockfile is missing approved installer package node_modules/{approved_pkg}")
        expected_key = f"{approved_pkg}@{entry['version']}"
        require(allow_scripts.get(expected_key) is True,
                f"allowScripts does not admit exact resolved {expected_key}")


def package_name_from_lock_path(lock_path: str) -> str:
    """Extract the npm package name from a lockfile packages key."""
    marker = "node_modules/"
    idx = lock_path.rfind(marker)
    require(idx >= 0, f"unexpected lockfile package path: {lock_path!r}")
    return lock_path[idx + len(marker):]


def update_allow_scripts(manifest: dict, lock: dict) -> dict[str, bool]:
    """Update exact versions for approved allowScripts and keep everything else default-deny."""
    existing = manifest.get("allowScripts")
    require(isinstance(existing, dict), "package.json is missing allowScripts")

    denied: dict[str, bool] = {}
    for spec, allowed in existing.items():
        require(isinstance(spec, str) and isinstance(allowed, bool),
                f"malformed allowScripts entry: {spec!r}")
        name, version = split_allow_script_key(spec)
        if allowed:
            require(name in APPROVED_ALLOW_SCRIPTS,
                    f"refusing to preserve unapproved allowScripts entry {spec!r}")
            require(version is not None and bool(VERSION_RE.match(version)),
                    f"existing allowScripts entry {spec!r} is not pinned to an exact version")
        else:
            denied[spec] = False

    packages = lock.get("packages")
    require(isinstance(packages, dict), "package-lock.json is missing packages")

    updated: dict[str, bool] = {}
    for approved_pkg in APPROVED_ALLOW_SCRIPTS:
        entry = packages.get(f"node_modules/{approved_pkg}")
        require(isinstance(entry, dict) and isinstance(entry.get("version"), str),
                f"lockfile is missing node_modules/{approved_pkg}")
        ver = entry["version"]
        require(bool(VERSION_RE.match(ver)),
                f"resolved {approved_pkg} version {ver!r} is not exact")
        updated[f"{approved_pkg}@{ver}"] = True

    # Preserve all existing deny entries and explicitly deny any newly
    # introduced transitive package with lifecycle scripts so
    # strict-allow-scripts installs stay default-deny.
    for path, entry in packages.items():
        if not path or not isinstance(entry, dict):
            continue
        if entry.get("hasInstallScript") is True:
            name = package_name_from_lock_path(path)
            if name not in APPROVED_ALLOW_SCRIPTS and name not in denied:
                denied[name] = False

    for spec in sorted(denied):
        updated[spec] = False

    return dict(sorted(updated.items()))


def write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def refresh_lockfile(agents_dir: Path, registry_url: str) -> None:
    """Refresh package-lock.json with lifecycle scripts disabled and verify via npm ci --ignore-scripts --dry-run."""
    base_url = validate_registry_url(registry_url)
    npm_bin = shutil.which("npm")
    require(npm_bin is not None, "npm is required to refresh package-lock.json")

    with tempfile.TemporaryDirectory(prefix="codewire-agents-npm-") as tmp:
        os.chmod(tmp, 0o700)
        cache_dir = Path(tmp) / "cache"
        cache_dir.mkdir(mode=0o700)
        env = {k: v for k, v in os.environ.items() if k != "NPM_CONFIG_PREFIX"}
        env["npm_config_cache"] = str(cache_dir)

        install_cmd = [
            npm_bin,
            "install",
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
        ]
        if base_url != DEFAULT_REGISTRY_URL:
            install_cmd.append(f"--registry={base_url}")

        res = subprocess.run(
            install_cmd,
            cwd=str(agents_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        require(res.returncode == 0,
                f"npm install --package-lock-only failed (exit {res.returncode}):\n{res.stderr.strip()}")

        verify_dir = Path(tmp) / "verify"
        verify_dir.mkdir(mode=0o700)
        shutil.copy2(agents_dir / "package.json", verify_dir / "package.json")
        shutil.copy2(agents_dir / "package-lock.json", verify_dir / "package-lock.json")
        ci_cmd = [
            npm_bin,
            "ci",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--dry-run",
        ]
        if base_url != DEFAULT_REGISTRY_URL:
            ci_cmd.append(f"--registry={base_url}")
        ci_res = subprocess.run(
            ci_cmd,
            cwd=str(verify_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        require(ci_res.returncode == 0,
                f"npm ci --ignore-scripts --dry-run failed (exit {ci_res.returncode}):\n{ci_res.stderr.strip()}")


def run_security_audits(
    root: Path,
    lockfile: Path,
    *,
    skip_osv: bool = False,
    osv_offline: bool = False,
    skip_audit: bool = False,
) -> None:
    """Run the repository JS supply-chain audit and osv-scanner against the lockfile."""
    if not skip_audit:
        audit = root / AUDIT_SCRIPT
        require(audit.is_file(), f"JS supply-chain audit script not found: {audit}")
        res = subprocess.run(
            [str(audit)],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=120,
        )
        require(res.returncode == 0,
                f"audit-js-supply-chain.sh failed (exit {res.returncode}):\n{res.stdout}\n{res.stderr}".strip())

    if not skip_osv:
        osv_bin = shutil.which("osv-scanner")
        require(osv_bin is not None, "osv-scanner is required to verify the refreshed lockfile")
        cmd = [osv_bin, "scan", "source", f"--lockfile={lockfile}"]
        if osv_offline:
            cmd += ["--offline", "--offline-vulnerabilities"]
        res = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=300,
        )
        require(res.returncode == 0,
                f"osv-scanner reported vulnerabilities or failed (exit {res.returncode}):\n{res.stdout}\n{res.stderr}".strip())


def update_agent_formats_manifest(manifest_path: Path, bumped: dict[str, dict[str, str]]) -> bool:
    """Keep crates/codewire-daemon/fixtures/agent-formats/manifest.json in sync for moved agents."""
    if not manifest_path.is_file():
        return False
    recorded = json.loads(manifest_path.read_text(encoding="utf-8"))
    require(isinstance(recorded, dict), f"{manifest_path} must be a JSON object")
    changed = False
    for pkg, info in bumped.items():
        if pkg in recorded and recorded[pkg] != info["to"]:
            recorded[pkg] = info["to"]
            changed = True
    if changed:
        write_json(manifest_path, recorded)
    return changed


def parse_package_filter(raw: str | None) -> list[str]:
    if not raw or not raw.strip():
        return list(MANAGED_AGENTS)
    selected = [item.strip() for item in raw.split(",") if item.strip()]
    unknown = [pkg for pkg in selected if pkg not in MANAGED_AGENTS]
    require(not unknown, f"unknown workspace agent package(s): {', '.join(unknown)}")
    return selected


def parse_overrides(items: list[str]) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for item in items:
        require("=" in item, f"--set expects PKG=VERSION, got {item!r}")
        pkg, _, ver = item.partition("=")
        require(pkg in MANAGED_AGENTS, f"--set names unmanaged package {pkg!r}")
        require(bool(VERSION_RE.match(ver)), f"--set version for {pkg} is not exact: {ver!r}")
        overrides[pkg] = ver
    return overrides


def compute_updates(
    deps: dict[str, str],
    target_packages: list[str],
    registry_url: str,
    overrides: dict[str, str] | None = None,
) -> dict[str, dict[str, str]]:
    overrides = overrides or {}
    updates: dict[str, dict[str, str]] = {}
    for pkg in target_packages:
        current = deps[pkg]
        latest = overrides[pkg] if pkg in overrides else fetch_latest_version(pkg, registry_url)
        if latest != current:
            updates[pkg] = {"from": current, "to": latest}
    return updates


def cmd_check(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    agents_dir = root / AGENTS_DIR
    manifest = json.loads((agents_dir / "package.json").read_text(encoding="utf-8"))
    deps = validate_manifest(manifest)
    target_packages = parse_package_filter(args.packages)
    updates = compute_updates(deps, target_packages, args.registry_url)
    summary = {
        "changed": bool(updates),
        "updates": updates,
        "current": deps,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    agents_dir = root / AGENTS_DIR
    manifest = json.loads((agents_dir / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((agents_dir / "package-lock.json").read_text(encoding="utf-8"))
    validate_lockfile(manifest, lock, allow_test_registry=args.allow_test_registry)
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    agents_dir = root / AGENTS_DIR
    pkg_path = agents_dir / "package.json"
    lock_path = agents_dir / "package-lock.json"
    formats_path = root / AGENT_FORMATS_MANIFEST

    orig_pkg = pkg_path.read_bytes()
    orig_lock = lock_path.read_bytes()
    orig_formats = formats_path.read_bytes() if formats_path.is_file() else None

    try:
        manifest = json.loads(orig_pkg.decode("utf-8"))
        deps = validate_manifest(manifest)
        target_packages = parse_package_filter(args.packages)
        overrides = parse_overrides(args.set or [])
        updates = compute_updates(deps, target_packages, args.registry_url, overrides)

        if not updates:
            summary = {
                "changed": False,
                "updates": {},
                "allow_scripts_updated": [],
                "agent_formats_updated": False,
            }
            output = json.dumps(summary, indent=2, sort_keys=True)
            if args.summary_out:
                Path(args.summary_out).write_text(output + "\n", encoding="utf-8")
            print(output)
            return 0

        for pkg, change in updates.items():
            manifest["dependencies"][pkg] = change["to"]
        write_json(pkg_path, manifest)

        refresh_lockfile(agents_dir, args.registry_url)

        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        old_allow = dict(manifest["allowScripts"])
        new_allow = update_allow_scripts(manifest, lock)
        manifest["allowScripts"] = new_allow
        write_json(pkg_path, manifest)

        allow_test_reg = is_loopback_registry(args.registry_url)
        validate_lockfile(manifest, lock, allow_test_registry=allow_test_reg)

        formats_updated = False
        if not args.skip_agent_formats:
            formats_updated = update_agent_formats_manifest(formats_path, updates)

        run_security_audits(
            root,
            lock_path,
            skip_osv=args.skip_osv,
            osv_offline=args.osv_offline,
            skip_audit=args.skip_audit,
        )

        allow_changed = [k for k in new_allow if old_allow.get(k) != new_allow[k]]
        summary = {
            "changed": True,
            "updates": updates,
            "allow_scripts_updated": sorted(allow_changed),
            "agent_formats_updated": formats_updated,
        }
        output = json.dumps(summary, indent=2, sort_keys=True)
        if args.summary_out:
            Path(args.summary_out).write_text(output + "\n", encoding="utf-8")
        print(output)
        return 0
    except Exception:
        pkg_path.write_bytes(orig_pkg)
        lock_path.write_bytes(orig_lock)
        if orig_formats is not None:
            formats_path.write_bytes(orig_formats)
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check and bump pinned workspace coding agents.")
    parser.add_argument("--root", default=str(ROOT), help="Repository root directory")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Check npm latest versions without modifying files")
    p_check.add_argument("--packages", default="", help="Comma-separated subset of managed packages")
    p_check.add_argument("--registry-url", default=DEFAULT_REGISTRY_URL, help="npm registry base URL")
    p_check.set_defaults(func=cmd_check)

    p_verify = sub.add_parser("verify", help="Verify manifest, allowScripts, and lockfile invariants")
    p_verify.add_argument("--allow-test-registry", action="store_true",
                          help="Accept loopback HTTP tarball URLs (tests only)")
    p_verify.set_defaults(func=cmd_verify)

    p_apply = sub.add_parser("apply", help="Bump outdated workspace agents and verify supply-chain checks")
    p_apply.add_argument("--packages", default="", help="Comma-separated subset of managed packages")
    p_apply.add_argument("--set", action="append", default=[],
                         help="Override target version as PKG=VERSION (repeatable)")
    p_apply.add_argument("--registry-url", default=DEFAULT_REGISTRY_URL, help="npm registry base URL")
    p_apply.add_argument("--skip-osv", action="store_true", help="Skip osv-scanner (tests only)")
    p_apply.add_argument("--osv-offline", action="store_true", help="Run osv-scanner in offline mode")
    p_apply.add_argument("--skip-audit", action="store_true", help="Skip audit-js-supply-chain.sh (tests only)")
    p_apply.add_argument("--skip-agent-formats", action="store_true",
                         help="Do not update crates/codewire-daemon/fixtures/agent-formats/manifest.json")
    p_apply.add_argument("--summary-out", default="", help="Write JSON summary to this file")
    p_apply.set_defaults(func=cmd_apply)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except BumpError as error:
        print(f"bump-workspace-agents: ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
