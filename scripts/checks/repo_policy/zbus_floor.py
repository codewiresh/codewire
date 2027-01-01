"""Keep Cargo lockfiles on patched zbus and zvariant releases.

RUSTSEC-2026-0724 (GHSA-pw6x-mf6v-82h4) affects zbus < 5.19.1 and 6.0.0..6.8.x.
RUSTSEC-2026-0740 (GHSA-v9rf-3vmw-55xv) affects zbus < 5.19.2 and 6.0.0..6.9.x.
RUSTSEC-2026-0741 (GHSA-v9rf-3vmw-55xv) affects zvariant < 5.15.2.
RUSTSEC-2026-0752 (GHSA-jpqc-cvpm-8cx4) affects zbus < 5.19.3 and 6.0.0..6.11.x.

Codewire keeps the root workspace on zbus >= 6.12.0 and the detached desktop
crate (crates/codewire-desktop/Cargo.lock, which uses zbus 5.x via
gpui_ce_linux -> accesskit_unix / atspi) on patched zbus >= 5.19.3 (or >= 6.12.0)
and zvariant >= 5.15.2.

This check prevents later lockfile changes from reintroducing vulnerable zbus
or zvariant releases:

- every zbus in a tracked Cargo lockfile other than
  crates/codewire-desktop/Cargo.lock (including Cargo.lock and
  deployments/docker/*.Cargo.lock) must be at least 6.12.0;
- crates/codewire-desktop/Cargo.lock must lock zbus 5.x >= 5.19.3 or >= 6.12.0
  (never < 5.19.3 or an unpatched 6.0.0..6.11.x release);
- every zvariant in any tracked Cargo lockfile must be at least 5.15.2;
- .supplychain/source-policy.json must not carry an exception for
  RUSTSEC-2026-0724, RUSTSEC-2026-0740, RUSTSEC-2026-0741, or RUSTSEC-2026-0752.
"""

from __future__ import annotations

from .shared import *

ADVISORIES = (
    "RUSTSEC-2026-0724",
    "RUSTSEC-2026-0740",
    "RUSTSEC-2026-0741",
    "RUSTSEC-2026-0752",
)
POLICY = ".supplychain/source-policy.json"
ZBUS_PACKAGE = "zbus"
ZVARIANT_PACKAGE = "zvariant"
PATCHED_V6_FLOOR = (6, 12, 0)
PATCHED_V5_FLOOR = (5, 19, 3)
ZVARIANT_FLOOR = (5, 15, 2)
DESKTOP_LOCK = "crates/codewire-desktop/Cargo.lock"
REQUIRED_LOCKS = ("Cargo.lock", DESKTOP_LOCK)
LOCKFILE = re.compile(r"(?:^|/)(?:[A-Za-z0-9_-]+\.)?Cargo\.lock$")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")


def _meets_floor(version: str, floor: tuple[int, int, int], *, exact_major: int | None = None) -> bool:
    match = SEMVER.match(version)
    if not match:
        return False
    core = tuple(int(part) for part in match.group(1, 2, 3))
    prerelease = match.group(4)
    if exact_major is not None and core[0] != exact_major:
        return False
    return core > floor or (core == floor and prerelease is None)


def is_patched_v6_version(version: str) -> bool:
    """Admit zbus >= 6.12.0 (excluding pre-releases of 6.12.0)."""
    return _meets_floor(version, PATCHED_V6_FLOOR)


def is_allowed_desktop_zbus_version(version: str) -> bool:
    """Admit patched zbus >= 6.12.0 or 5.x >= 5.19.3."""
    return is_patched_v6_version(version) or _meets_floor(version, PATCHED_V5_FLOOR, exact_major=5)


def is_patched_zvariant_version(version: str) -> bool:
    """Admit zvariant >= 5.15.2 (excluding pre-releases of 5.15.2)."""
    return _meets_floor(version, ZVARIANT_FLOOR)


def lock_failures(path: str, text: str) -> list[str]:
    try:
        lock = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [f"{path} is not a valid Cargo lockfile: {error}"]
    failures = []
    v6_floor = ".".join(map(str, PATCHED_V6_FLOOR))
    v5_floor = ".".join(map(str, PATCHED_V5_FLOOR))
    zv_floor = ".".join(map(str, ZVARIANT_FLOOR))
    for package in lock.get("package", []):
        name = package.get("name")
        version = str(package.get("version", ""))
        if name == ZBUS_PACKAGE:
            if path == DESKTOP_LOCK:
                if not is_allowed_desktop_zbus_version(version):
                    failures.append(
                        f"{path} locks {ZBUS_PACKAGE} {version!s}; must be "
                        f"5.x >= {v5_floor} or >= {v6_floor} "
                        "(RUSTSEC-2026-0724 / RUSTSEC-2026-0740 / RUSTSEC-2026-0752)"
                    )
            elif not is_patched_v6_version(version):
                failures.append(
                    f"{path} locks {ZBUS_PACKAGE} {version!s}; every non-desktop "
                    f"{ZBUS_PACKAGE} release must be >= {v6_floor} "
                    "(RUSTSEC-2026-0724 / RUSTSEC-2026-0740 / RUSTSEC-2026-0752)"
                )
        elif name == ZVARIANT_PACKAGE:
            if not is_patched_zvariant_version(version):
                failures.append(
                    f"{path} locks {ZVARIANT_PACKAGE} {version!s}; every "
                    f"{ZVARIANT_PACKAGE} release must be >= {zv_floor} "
                    "(RUSTSEC-2026-0741)"
                )
    return failures


def policy_failures(policy: dict) -> list[str]:
    failures = []
    for exception in policy.get("exceptions", []):
        advisory_id = exception.get("advisory_id")
        if advisory_id in ADVISORIES:
            failures.append(
                f"{POLICY}: {advisory_id} exception is no longer needed; "
                "all tracked lockfiles use patched zbus/zvariant"
            )
    return failures


def self_test() -> list[str]:
    failures: list[str] = []

    def expect(label: str, got: list[str], count: int) -> None:
        if len(got) != count:
            failures.append(f"zbus floor self-test: {label} gave {got!r}")

    for version in ("6.12.0", "6.13.0", "7.0.0", "6.12.0+build.1"):
        if not is_patched_v6_version(version):
            failures.append(f"zbus floor self-test: {version} was refused")
    for version in ("6.12.0-rc.1", "6.11.1", "6.11.0", "6.10.0", "6.9.0", "5.19.3", "5.19.2", "5.16.0", "6.12", "", "latest"):
        if is_patched_v6_version(version):
            failures.append(f"zbus floor self-test: {version!r} was admitted")

    for version in ("5.19.3", "5.19.4", "5.20.0", "6.12.0", "6.13.0"):
        if not is_allowed_desktop_zbus_version(version):
            failures.append(f"zbus floor self-test: desktop {version} was refused")
    for version in ("5.19.3-rc.1", "5.19.2", "5.19.1", "5.16.0", "4.4.0", "6.11.0", "6.10.0", "6.12.0-rc.1"):
        if is_allowed_desktop_zbus_version(version):
            failures.append(f"zbus floor self-test: desktop {version!r} was admitted")

    for version in ("5.15.2", "5.15.3", "5.16.0", "6.0.0"):
        if not is_patched_zvariant_version(version):
            failures.append(f"zbus floor self-test: zvariant {version} was refused")
    for version in ("5.15.2-rc.1", "5.15.1", "5.14.0", "4.2.0", ""):
        if is_patched_zvariant_version(version):
            failures.append(f"zbus floor self-test: zvariant {version!r} was admitted")

    v612_lock = 'version = 4\n\n[[package]]\nname = "zbus"\nversion = "6.12.0"\n'
    v611_lock = 'version = 4\n\n[[package]]\nname = "zbus"\nversion = "6.11.0"\n'
    v5193_lock = (
        'version = 4\n\n[[package]]\nname = "zbus"\nversion = "5.19.3"\n'
        '\n[[package]]\nname = "zvariant"\nversion = "5.15.2"\n'
    )
    v5192_lock = 'version = 4\n\n[[package]]\nname = "zbus"\nversion = "5.19.2"\n'
    zv5151_lock = (
        'version = 4\n\n[[package]]\nname = "zbus"\nversion = "5.19.3"\n'
        '\n[[package]]\nname = "zvariant"\nversion = "5.15.1"\n'
    )

    expect("root lock with zbus 6.12.0", lock_failures("Cargo.lock", v612_lock), 0)
    expect("root lock with zbus 6.11.0", lock_failures("Cargo.lock", v611_lock), 1)
    expect("root lock with zbus 5.19.3", lock_failures("Cargo.lock", v5193_lock), 1)
    expect(
        "docker lock with zbus 5.19.3",
        lock_failures("deployments/docker/derp.Cargo.lock", v5193_lock),
        1,
    )
    expect("desktop lock with zbus 5.19.3 + zvariant 5.15.2", lock_failures(DESKTOP_LOCK, v5193_lock), 0)
    expect("desktop lock with zbus 6.12.0", lock_failures(DESKTOP_LOCK, v612_lock), 0)
    expect("desktop lock with zbus 5.19.2", lock_failures(DESKTOP_LOCK, v5192_lock), 1)
    expect("desktop lock with zbus 6.11.0", lock_failures(DESKTOP_LOCK, v611_lock), 1)
    expect("desktop lock with zvariant 5.15.1", lock_failures(DESKTOP_LOCK, zv5151_lock), 1)
    expect("malformed lockfile", lock_failures("Cargo.lock", "[[package]\n"), 1)

    for path in ("Cargo.lock", DESKTOP_LOCK, "deployments/docker/derp.Cargo.lock"):
        if not LOCKFILE.search(path):
            failures.append(f"zbus floor self-test: {path} is not read as a lockfile")

    expect("clean policy", policy_failures({"exceptions": []}), 0)
    expect(
        "stale 0724 exception",
        policy_failures({"exceptions": [{"advisory_id": "RUSTSEC-2026-0724"}]}),
        1,
    )
    expect(
        "unneeded 0740 exception",
        policy_failures({"exceptions": [{"advisory_id": "RUSTSEC-2026-0740"}]}),
        1,
    )
    expect(
        "unneeded 0752 exception",
        policy_failures({"exceptions": [{"advisory_id": "RUSTSEC-2026-0752"}]}),
        1,
    )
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
    failures = [f"{path} is missing" for path in REQUIRED_LOCKS if path not in locks]
    for path in locks:
        failures.extend(lock_failures(path, read_text(path)))
    failures.extend(policy_failures(policy))
    if report("zbus floor", failures):
        return 1
    print(f"zbus floor: OK ({len(locks)} lockfiles)")
    return 0
