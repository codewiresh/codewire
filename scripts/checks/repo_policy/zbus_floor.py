"""Keep root and service Cargo lockfiles on patched zbus >= 6.9.0.

RUSTSEC-2026-0724 ("A message with an unknown header field can cut a program
off from D-Bus", GHSA-pw6x-mf6v-82h4) affects zbus < 6.9.0 and has no patched
5.x release.

Codewire upgraded the root workspace (codewire-protected-store) to
secret-service 6.0.0 -> zbus 6.9.0. Only the detached desktop crate
(crates/codewire-desktop/Cargo.lock) still locks zbus 5.16.0 because
gpui_ce_linux depends on accesskit_unix and atspi, neither of which has an
upstream release supporting zbus 6 yet.

.supplychain/source-policy.json excepts RUSTSEC-2026-0724 for zbus only until
its expiry date (owner approved 2026-12-27 on #3013). This check narrows that
exception and stays afterwards so no later change reintroduces vulnerable zbus:

- every zbus in a tracked Cargo lockfile other than
  crates/codewire-desktop/Cargo.lock (including Cargo.lock and
  deployments/docker/*.Cargo.lock) must be at least 6.9.0;
- crates/codewire-desktop/Cargo.lock may lock zbus 5.x (>= 5.16.0) only while
  the RUSTSEC-2026-0724 exception is present in .supplychain/source-policy.json,
  and may never lock an unpatched 6.0.0..6.8.x release; once the exception is
  removed, crates/codewire-desktop/Cargo.lock must also be at least 6.9.0;
- the RUSTSEC-2026-0724 exception in .supplychain/source-policy.json, while
  present, has not passed its expiry date.
"""

from __future__ import annotations

import datetime

from .shared import *

ADVISORY = "RUSTSEC-2026-0724"
POLICY = ".supplychain/source-policy.json"
PACKAGE = "zbus"
PATCHED_FLOOR = (6, 9, 0)
DESKTOP_V5_FLOOR = (5, 16, 0)
DESKTOP_LOCK = "crates/codewire-desktop/Cargo.lock"
REQUIRED_LOCKS = ("Cargo.lock", DESKTOP_LOCK)
LOCKFILE = re.compile(r"(?:^|/)(?:[A-Za-z0-9_-]+\.)?Cargo\.lock$")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")


def is_patched_version(version: str) -> bool:
    """Admit zbus >= 6.9.0 (excluding pre-releases of 6.9.0)."""
    match = SEMVER.match(version)
    if not match:
        return False
    core = tuple(int(part) for part in match.group(1, 2, 3))
    prerelease = match.group(4)
    return core > PATCHED_FLOOR or (core == PATCHED_FLOOR and prerelease is None)


def is_allowed_desktop_version(version: str, *, exception_active: bool) -> bool:
    """Admit patched zbus >= 6.9.0, or 5.16.0+ in 5.x while the desktop exception is active."""
    if is_patched_version(version):
        return True
    if not exception_active:
        return False
    match = SEMVER.match(version)
    if not match:
        return False
    core = tuple(int(part) for part in match.group(1, 2, 3))
    prerelease = match.group(4)
    if core[0] != 5:
        return False
    return core > DESKTOP_V5_FLOOR or (core == DESKTOP_V5_FLOOR and prerelease is None)


def has_exception(policy: dict) -> bool:
    return any(
        exception.get("advisory_id") == ADVISORY
        for exception in policy.get("exceptions", [])
    )


def lock_failures(path: str, text: str, *, exception_active: bool) -> list[str]:
    try:
        lock = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [f"{path} is not a valid Cargo lockfile: {error}"]
    failures = []
    for package in lock.get("package", []):
        if package.get("name") != PACKAGE:
            continue
        version = str(package.get("version", ""))
        if path == DESKTOP_LOCK:
            if not is_allowed_desktop_version(version, exception_active=exception_active):
                if exception_active:
                    failures.append(
                        f"{path} locks {PACKAGE} {version!s}; while {ADVISORY} is excepted "
                        f"for desktop, {PACKAGE} must be 5.x >= "
                        f"{'.'.join(map(str, DESKTOP_V5_FLOOR))} or >= "
                        f"{'.'.join(map(str, PATCHED_FLOOR))}"
                    )
                else:
                    failures.append(
                        f"{path} locks {PACKAGE} {version!s}; every {PACKAGE} release "
                        f"must be {'.'.join(map(str, PATCHED_FLOOR))} or later ({ADVISORY})"
                    )
        elif not is_patched_version(version):
            failures.append(
                f"{path} locks {PACKAGE} {version!s}; only {DESKTOP_LOCK} may carry "
                f"unpatched {PACKAGE} < {'.'.join(map(str, PATCHED_FLOOR))} ({ADVISORY})"
            )
    return failures


def expiry_failures(policy: dict, today: datetime.date) -> list[str]:
    for exception in policy.get("exceptions", []):
        if exception.get("advisory_id") != ADVISORY:
            continue
        try:
            expires = datetime.date.fromisoformat(str(exception.get("expires", "")))
        except ValueError:
            return [f"{POLICY}: the {ADVISORY} exception has no valid expires date"]
        if today > expires:
            return [
                f"{POLICY}: the {ADVISORY} exception expired on {expires}; "
                "upgrade crates/codewire-desktop to zbus >= 6.9.0 or renew after review"
            ]
    return []


def self_test() -> list[str]:
    failures: list[str] = []

    def expect(label: str, got: list[str], count: int) -> None:
        if len(got) != count:
            failures.append(f"zbus floor self-test: {label} gave {got!r}")

    for version in ("6.9.0", "6.9.1", "6.10.0", "7.0.0", "6.9.0+build.1"):
        if not is_patched_version(version):
            failures.append(f"zbus floor self-test: {version} was refused")
    for version in ("6.9.0-rc.1", "6.8.0", "6.0.0", "5.19.0", "5.16.0", "5.15.0", "6.9", "", "latest"):
        if is_patched_version(version):
            failures.append(f"zbus floor self-test: {version!r} was admitted")

    patched_lock = 'version = 4\n\n[[package]]\nname = "zbus"\nversion = "6.9.0"\n'
    v519_lock = 'version = 4\n\n[[package]]\nname = "zbus"\nversion = "5.19.0"\n'
    v516_lock = 'version = 4\n\n[[package]]\nname = "zbus"\nversion = "5.16.0"\n'
    v515_lock = 'version = 4\n\n[[package]]\nname = "zbus"\nversion = "5.15.0"\n'
    v68_lock = 'version = 4\n\n[[package]]\nname = "zbus"\nversion = "6.8.0"\n'

    expect("root lock with zbus 6.9.0", lock_failures("Cargo.lock", patched_lock, exception_active=True), 0)
    expect("root lock with zbus 5.19.0", lock_failures("Cargo.lock", v519_lock, exception_active=True), 1)
    expect("root lock with zbus 6.8.0", lock_failures("Cargo.lock", v68_lock, exception_active=True), 1)
    expect(
        "docker lock with zbus 5.16.0",
        lock_failures("deployments/docker/derp.Cargo.lock", v516_lock, exception_active=True),
        1,
    )
    expect("desktop lock with zbus 5.16.0 while excepted", lock_failures(DESKTOP_LOCK, v516_lock, exception_active=True), 0)
    expect("desktop lock with zbus 5.19.0 while excepted", lock_failures(DESKTOP_LOCK, v519_lock, exception_active=True), 0)
    expect("desktop lock with zbus 6.9.0 while excepted", lock_failures(DESKTOP_LOCK, patched_lock, exception_active=True), 0)
    expect("desktop lock with zbus 5.15.0 while excepted", lock_failures(DESKTOP_LOCK, v515_lock, exception_active=True), 1)
    expect("desktop lock with zbus 6.8.0 while excepted", lock_failures(DESKTOP_LOCK, v68_lock, exception_active=True), 1)
    expect("desktop lock with zbus 5.16.0 without exception", lock_failures(DESKTOP_LOCK, v516_lock, exception_active=False), 1)
    expect("desktop lock with zbus 6.9.0 without exception", lock_failures(DESKTOP_LOCK, patched_lock, exception_active=False), 0)
    expect("malformed lockfile", lock_failures("Cargo.lock", "[[package]\n", exception_active=True), 1)

    for path in ("Cargo.lock", DESKTOP_LOCK, "deployments/docker/derp.Cargo.lock"):
        if not LOCKFILE.search(path):
            failures.append(f"zbus floor self-test: {path} is not read as a lockfile")

    policy = {"exceptions": [{"advisory_id": ADVISORY, "expires": "2027-02-08"}]}
    expect("exception on its last day", expiry_failures(policy, datetime.date(2027, 2, 8)), 0)
    expect("exception after expiry", expiry_failures(policy, datetime.date(2027, 2, 9)), 1)
    expect(
        "invalid expiry date",
        expiry_failures({"exceptions": [{"advisory_id": ADVISORY, "expires": "soon"}]}, datetime.date(2026, 12, 27)),
        1,
    )
    expect("no exception", expiry_failures({"exceptions": []}, datetime.date(2028, 1, 1)), 0)
    return failures


def check_zbus_floor(args: argparse.Namespace) -> int:
    if args.self_test:
        if report("zbus floor", self_test()):
            return 1
        print("zbus floor: OK (self-test)")
        return 0
    files = git_source_files()
    locks = sorted(path for path in files if LOCKFILE.search(path))
    policy = read_json(POLICY)
    exception_active = has_exception(policy)
    failures = [f"{path} is missing" for path in REQUIRED_LOCKS if path not in locks]
    for path in locks:
        failures.extend(lock_failures(path, read_text(path), exception_active=exception_active))
    failures.extend(expiry_failures(policy, datetime.datetime.now(datetime.timezone.utc).date()))
    if report("zbus floor", failures):
        return 1
    print(f"zbus floor: OK ({len(locks)} lockfiles)")
    return 0
