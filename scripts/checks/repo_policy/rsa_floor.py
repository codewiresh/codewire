"""No compiled crate uses rsa below 0.10.0, and sqlx-mysql stays disabled.

RUSTSEC-2023-0071 / GHSA-c38w-74pg-36hr / CVE-2023-49092 (the Marvin timing
attack) affects every rsa release below 0.10.0, including 0.10.0-rc.* pre-
releases. Codewire compiles rsa 0.10.0 (via russh 0.65.4, ssh-key 0.7.0-rc.12
and codewire-protected-store). Cargo still resolves rsa 0.9.10 into Cargo.lock
solely through sqlx's optional sqlx-mysql driver, which Codewire never enables
or compiles.

.supplychain/source-policy.json excepts RUSTSEC-2023-0071 and
GHSA-c38w-74pg-36hr for rsa only until their expiry date (#3981). Supplychain
cannot scope an exception by version or feature graph, so this check narrows it
and stays afterwards so no later change reintroduces an unpatched compiled rsa:

- in every tracked Cargo lockfile (Cargo.lock, crates/codewire-desktop/Cargo.lock
  and deployments/docker/*.Cargo.lock), every rsa below 0.10.0 (including
  0.10.0-rc.*) may only be depended on by sqlx-mysql, and sqlx-mysql itself may
  only be depended on by sqlx / sqlx-macros / sqlx-macros-core;
- no Cargo manifest enables an sqlx mysql* or all-databases feature or depends
  on sqlx-mysql;
- neither the RUSTSEC-2023-0071 nor the GHSA-c38w-74pg-36hr exception in
  .supplychain/source-policy.json, while present, has passed its expiry date.
"""

from __future__ import annotations

import datetime

from .shared import *

ADVISORIES = ("RUSTSEC-2023-0071", "GHSA-c38w-74pg-36hr")
ADVISORY_LABEL = " / ".join(ADVISORIES)
POLICY = ".supplychain/source-policy.json"
PACKAGE = "rsa"
FLOOR = (0, 10, 0)
SQLX_MYSQL = "sqlx-mysql"
SQLX_CRATES = frozenset({"sqlx", "sqlx-macros", "sqlx-macros-core"})
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")
REQUIRED_LOCKS = ("Cargo.lock", "crates/codewire-desktop/Cargo.lock")
LOCKFILE = re.compile(r"(?:^|/)(?:[A-Za-z0-9_-]+\.)?Cargo\.lock$")
MANIFEST = re.compile(r"(?:^|/)Cargo\.toml$")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")
FORWARDED_MYSQL_FEATURE = re.compile(
    r"^(?:sqlx(?:-macros(?:-core)?)?\??/(?:mysql|all-databases)|dep:sqlx-mysql$|sqlx-mysql(?:$|\??/))"
)


def patched_version(version: str) -> bool:
    """Admit rsa 0.10.0 or later (no pre-releases below 0.10.0)."""
    match = SEMVER.match(version)
    if not match:
        return False
    core = tuple(int(part) for part in match.group(1, 2, 3))
    prerelease = match.group(4)
    return core > FLOOR or (core == FLOOR and prerelease is None)


def dependency_tables(manifest: dict) -> list[tuple[str, dict]]:
    """Every dependency table, with a label, including target and workspace ones."""
    tables = [(name, manifest.get(name)) for name in DEPENDENCY_TABLES]
    workspace = manifest.get("workspace")
    if isinstance(workspace, dict):
        tables.append(("workspace.dependencies", workspace.get("dependencies")))
    targets = manifest.get("target")
    if isinstance(targets, dict):
        for target, entry in targets.items():
            if isinstance(entry, dict):
                tables.extend((f"target.{target}.{name}", entry.get(name)) for name in DEPENDENCY_TABLES)
    return [(label, table) for label, table in tables if isinstance(table, dict)]


def manifest_failures(path: str, text: str) -> list[str]:
    try:
        manifest = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [f"{path} is not a valid Cargo manifest: {error}"]
    failures: list[str] = []
    for feature, enables in (manifest.get("features") or {}).items():
        for entry in enables if isinstance(enables, list) else []:
            if isinstance(entry, str) and FORWARDED_MYSQL_FEATURE.match(entry):
                failures.append(
                    f"{path} feature {feature!r} enables {entry!r}; sqlx-mysql must stay disabled "
                    f"because it pulls unpatched rsa < 0.10.0 ({ADVISORY_LABEL})"
                )
    for label, table in dependency_tables(manifest):
        for name, spec in table.items():
            package = spec.get("package", name) if isinstance(spec, dict) else name
            if package == SQLX_MYSQL:
                failures.append(
                    f"{path} [{label}] depends on {SQLX_MYSQL}; sqlx-mysql must stay disabled "
                    f"because it pulls unpatched rsa < 0.10.0 ({ADVISORY_LABEL})"
                )
            if package in SQLX_CRATES and isinstance(spec, dict):
                for feature in spec.get("features", []):
                    if isinstance(feature, str) and (
                        feature.startswith("mysql") or feature == "all-databases"
                    ):
                        failures.append(
                            f"{path} [{label}] enables {package} feature {feature!r}; sqlx-mysql "
                            f"must stay disabled because it pulls unpatched rsa < 0.10.0 ({ADVISORY_LABEL})"
                        )
    return failures


def lock_failures(path: str, text: str) -> list[str]:
    try:
        lock = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [f"{path} is not a valid Cargo lockfile: {error}"]
    packages = lock.get("package", [])
    unpatched_rsa: set[str] = set()
    for package in packages:
        if package.get("name") != PACKAGE:
            continue
        version = str(package.get("version", ""))
        if not patched_version(version):
            unpatched_rsa.add(version)
    if not unpatched_rsa:
        return []

    failures: list[str] = []
    rsa_dependents: dict[str, set[str]] = {version: set() for version in unpatched_rsa}
    for package in packages:
        owner_name = str(package.get("name", ""))
        owner_version = str(package.get("version", ""))
        owner = f"{owner_name} {owner_version}"
        for dep in package.get("dependencies", []):
            dep_name, _, rest = str(dep).partition(" ")
            dep_version, _, _source = rest.partition(" ")
            if dep_name == PACKAGE:
                matched = (
                    [dep_version] if dep_version in unpatched_rsa
                    else sorted(unpatched_rsa) if not dep_version
                    else []
                )
                for version in matched:
                    rsa_dependents[version].add(owner_name)
                    if owner_name != SQLX_MYSQL:
                        failures.append(
                            f"{path}: {owner} depends on unpatched {PACKAGE} {version}; every "
                            f"compiled crate must use {PACKAGE} >= {'.'.join(map(str, FLOOR))} "
                            f"({ADVISORY_LABEL})"
                        )
            elif dep_name == SQLX_MYSQL and owner_name not in SQLX_CRATES:
                failures.append(
                    f"{path}: {owner} depends on {SQLX_MYSQL}; only sqlx optional driver edges "
                    f"may reference {SQLX_MYSQL} ({ADVISORY_LABEL})"
                )

    for version in sorted(unpatched_rsa):
        if SQLX_MYSQL not in rsa_dependents[version]:
            failures.append(
                f"{path} locks unpatched {PACKAGE} {version} without a {SQLX_MYSQL} dependent; "
                f"remove it or upgrade to {PACKAGE} >= {'.'.join(map(str, FLOOR))} ({ADVISORY_LABEL})"
            )
    return failures


def expiry_failures(policy: dict, today: datetime.date) -> list[str]:
    failures: list[str] = []
    for exception in policy.get("exceptions", []):
        advisory = exception.get("advisory_id")
        if advisory not in ADVISORIES:
            continue
        try:
            expires = datetime.date.fromisoformat(str(exception.get("expires", "")))
        except ValueError:
            failures.append(f"{POLICY}: the {advisory} exception has no valid expires date")
            continue
        if today > expires:
            failures.append(
                f"{POLICY}: the {advisory} exception expired on {expires}; "
                "remove lock-only rsa 0.9.x or renew after review"
            )
    return failures


def self_test() -> list[str]:
    failures: list[str] = []

    def expect(label: str, got: list[str], count: int) -> None:
        if len(got) != count:
            failures.append(f"rsa floor self-test: {label} gave {got!r}")

    for version in ("0.10.0", "0.10.1", "0.11.0", "1.0.0", "0.10.0+build.1"):
        if not patched_version(version):
            failures.append(f"rsa floor self-test: {version} was refused")
    for version in (
        "0.10.0-rc.18",
        "0.10.0-rc.22",
        "0.9.10",
        "0.9.8",
        "0.8.2",
        "0.10",
        "",
        "latest",
    ):
        if patched_version(version):
            failures.append(f"rsa floor self-test: {version!r} was admitted")

    valid_lock = (
        'version = 4\n\n'
        '[[package]]\nname = "rsa"\nversion = "0.10.0"\n\n'
        '[[package]]\nname = "rsa"\nversion = "0.9.10"\n\n'
        '[[package]]\nname = "russh"\nversion = "0.65.4"\ndependencies = ["rsa 0.10.0"]\n\n'
        '[[package]]\nname = "sqlx-mysql"\nversion = "0.8.6"\ndependencies = ["rsa 0.9.10"]\n\n'
        '[[package]]\nname = "sqlx"\nversion = "0.8.6"\ndependencies = ["sqlx-mysql"]\n'
    )
    expect("patched 0.10.0 alongside lock-only sqlx-mysql 0.9.10", lock_failures("Cargo.lock", valid_lock), 0)
    expect(
        "only patched 0.10.0 locked",
        lock_failures(
            "Cargo.lock",
            'version = 4\n\n[[package]]\nname = "rsa"\nversion = "0.10.0"\n\n'
            '[[package]]\nname = "russh"\nversion = "0.65.4"\ndependencies = ["rsa"]\n',
        ),
        0,
    )
    expect(
        "russh depending on rsa 0.10.0-rc.18",
        lock_failures(
            "Cargo.lock",
            'version = 4\n\n[[package]]\nname = "rsa"\nversion = "0.10.0-rc.18"\n\n'
            '[[package]]\nname = "russh"\nversion = "0.65.1"\ndependencies = ["rsa"]\n',
        ),
        2,
    )
    expect(
        "workspace crate depending on rsa 0.9.10",
        lock_failures(
            "Cargo.lock",
            valid_lock + '\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["rsa 0.9.10"]\n',
        ),
        1,
    )
    expect(
        "workspace crate depending on sqlx-mysql",
        lock_failures(
            "Cargo.lock",
            valid_lock + '\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["sqlx-mysql"]\n',
        ),
        1,
    )
    expect(
        "orphan unpatched rsa with no dependents",
        lock_failures("Cargo.lock", 'version = 4\n\n[[package]]\nname = "rsa"\nversion = "0.9.10"\n'),
        1,
    )
    expect("malformed lockfile", lock_failures("Cargo.lock", "[[package]\n"), 1)

    expect(
        "postgres-only sqlx manifest",
        manifest_failures("a/Cargo.toml", '[dependencies]\nsqlx = { version = "0.8", features = ["postgres", "json"] }\n'),
        0,
    )
    for feature in ("mysql", "mysql-tls", "all-databases"):
        expect(
            f"sqlx feature {feature}",
            manifest_failures("a/Cargo.toml", f'[dependencies]\nsqlx = {{ workspace = true, features = ["{feature}"] }}\n'),
            1,
        )
    expect(
        "workspace sqlx mysql feature",
        manifest_failures("Cargo.toml", '[workspace.dependencies]\nsqlx = { version = "0.8", features = ["mysql"] }\n'),
        1,
    )
    expect(
        "target dev-dependency sqlx mysql feature",
        manifest_failures(
            "a/Cargo.toml",
            '[target.\'cfg(unix)\'.dev-dependencies]\nsqlx = { version = "0.8", features = ["mysql"] }\n',
        ),
        1,
    )
    for forwarded in (
        "sqlx/mysql",
        "sqlx?/mysql",
        "sqlx/all-databases",
        "sqlx-macros/mysql",
        "sqlx-macros-core?/mysql",
        "dep:sqlx-mysql",
        "sqlx-mysql/json",
    ):
        expect(
            f"forwarded feature {forwarded}",
            manifest_failures("a/Cargo.toml", f'[features]\nlocal = ["{forwarded}"]\n'),
            1,
        )
    expect(
        "postgres feature forwarding",
        manifest_failures("a/Cargo.toml", '[features]\nlocal = ["sqlx/postgres", "dep:sqlx"]\n'),
        0,
    )
    expect(
        "direct sqlx-mysql dependency",
        manifest_failures("a/Cargo.toml", '[dependencies]\nsqlx-mysql = "0.8"\n'),
        1,
    )
    expect(
        "renamed sqlx-mysql dependency",
        manifest_failures("a/Cargo.toml", '[dependencies]\ndb = { package = "sqlx-mysql", version = "0.8" }\n'),
        1,
    )

    policy = {
        "exceptions": [
            {"advisory_id": "RUSTSEC-2023-0071", "expires": "2026-12-31"},
            {"advisory_id": "GHSA-c38w-74pg-36hr", "expires": "2026-12-31"},
        ]
    }
    expect("exceptions on last day", expiry_failures(policy, datetime.date(2026, 12, 31)), 0)
    expect("exceptions after expiry", expiry_failures(policy, datetime.date(2027, 1, 1)), 2)
    expect(
        "invalid expiry date",
        expiry_failures({"exceptions": [{"advisory_id": "GHSA-c38w-74pg-36hr", "expires": "soon"}]}, datetime.date(2026, 12, 4)),
        1,
    )
    expect("no exceptions", expiry_failures({"exceptions": []}, datetime.date(2028, 1, 1)), 0)

    for path in ("Cargo.lock", "crates/codewire-desktop/Cargo.lock", "deployments/docker/derp.Cargo.lock"):
        if not LOCKFILE.search(path):
            failures.append(f"rsa floor self-test: {path} is not read as a lockfile")
    return failures


def check_rsa_floor(args: argparse.Namespace) -> int:
    if args.self_test:
        if report("rsa floor", self_test()):
            return 1
        print("rsa floor: OK (self-test)")
        return 0
    files = git_source_files()
    locks = sorted(path for path in files if LOCKFILE.search(path))
    manifests = sorted(path for path in files if MANIFEST.search(path))
    failures = [f"{path} is missing" for path in REQUIRED_LOCKS if path not in locks]
    for path in locks:
        failures.extend(lock_failures(path, read_text(path)))
    for path in manifests:
        failures.extend(manifest_failures(path, read_text(path)))
    failures.extend(expiry_failures(read_json(POLICY), datetime.datetime.now(datetime.timezone.utc).date()))
    if report("rsa floor", failures):
        return 1
    print(f"rsa floor: OK ({len(locks)} lockfiles, {len(manifests)} manifests)")
    return 0
