"""curve25519-dalek never builds its affected AVX-512 backend.

RUSTSEC-2026-0620 ("Scalar Multiplication Arithmetic Bug in AVX-512 Backend")
affects curve25519-dalek 1.1.0 through 5.0.0, and is fixed in 5.1.0. Only the
avx512 (avx512ifma + avx512vl) Edwards/Ristretto backend is affected; serial,
fiat, simd (AVX2) and Montgomery x-only multiplication are unaffected.

Codewire upgrades curve25519-dalek 5.x to 5.1.0 directly, while transitive
dependencies (boringtun 0.7.1, crypto_box 0.9.1, nkeys 0.4.5 via async-nats)
still require curve25519-dalek 4.x, which has no patched 4.x release. In
curve25519-dalek 4.1.3 the AVX-512 backend only compiles on a nightly Rust
compiler, so it is dead code on Codewire's pinned stable toolchain.

.supplychain/source-policy.json excepts RUSTSEC-2026-0620 for curve25519-dalek
only until its expiry date (#6793). This check narrows that exception and stays
afterwards so no later change reintroduces the vulnerable backend:

- every curve25519-dalek in a tracked Cargo lockfile (Cargo.lock,
  crates/codewire-desktop/Cargo.lock and deployments/docker/*.Cargo.lock) is
  either 4.1.3 (or a later 4.x release) or at least 5.1.0 — never 5.0.x or
  below 4.1.3;
- rust-toolchain.toml pins a stable channel (never nightly or beta, which is
  required to compile the AVX-512 backend in 4.1.3);
- no tracked Cargo config, manifest, build script, workflow, Dockerfile,
  Makefile or script sets curve25519_dalek_backend to avx512 or
  unstable_avx512;
- the RUSTSEC-2026-0620 exception in .supplychain/source-policy.json, while
  present, has not passed its expiry date.
"""

from __future__ import annotations

import datetime

from .shared import *

ADVISORY = "RUSTSEC-2026-0620"
POLICY = ".supplychain/source-policy.json"
TOOLCHAIN = "rust-toolchain.toml"
PACKAGE = "curve25519-dalek"
FLOOR_V4 = (4, 1, 3)
FLOOR_V5 = (5, 1, 0)
REQUIRED_LOCKS = ("Cargo.lock", "crates/codewire-desktop/Cargo.lock")
LOCKFILE = re.compile(r"(?:^|/)(?:[A-Za-z0-9_-]+\.)?Cargo\.lock$")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")
STABLE_CHANNEL = re.compile(r"^(?:stable|\d+\.\d+(?:\.\d+)?)$")
AVX512_BACKEND_CFG = re.compile(
    r"""\bcurve25519_dalek_backend\s*=\s*(?:\\?["'])?(?:unstable_)?avx512\b"""
)
SELF_PATH = "scripts/checks/repo_policy/curve25519_dalek_backend.py"
CARGO_CONFIG = re.compile(r"(?:^|/)\.cargo/config(?:\.toml)?$")
MANIFEST_OR_BUILD = re.compile(r"(?:^|/)(?:Cargo\.toml|build\.rs|Makefile|[^/]+\.mk|Dockerfile[^/]*)$")


def allowed_version(version: str) -> bool:
    """Admit 4.1.3+ in the 4.x line (stable-only, AVX-512 dead code) or 5.1.0+."""
    match = SEMVER.match(version)
    if not match:
        return False
    core = tuple(int(part) for part in match.group(1, 2, 3))
    prerelease = match.group(4)
    if core[0] == 4:
        return core > FLOOR_V4 or (core == FLOOR_V4 and prerelease is None)
    return core > FLOOR_V5 or (core == FLOOR_V5 and prerelease is None)


def lock_failures(path: str, text: str) -> list[str]:
    try:
        lock = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [f"{path} is not a valid Cargo lockfile: {error}"]
    failures = []
    for package in lock.get("package", []):
        if package.get("name") != PACKAGE:
            continue
        version = str(package.get("version", ""))
        if not allowed_version(version):
            failures.append(
                f"{path} locks {PACKAGE} {version!s}; every 5.x release must be "
                f"{'.'.join(map(str, FLOOR_V5))} or later and 4.x must be at least "
                f"{'.'.join(map(str, FLOOR_V4))} ({ADVISORY})"
            )
    return failures


def toolchain_failures(path: str, text: str) -> list[str]:
    try:
        config = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [f"{path} is not valid TOML: {error}"]
    toolchain = config.get("toolchain")
    if not isinstance(toolchain, dict):
        return [f"{path} has no [toolchain] table ({ADVISORY})"]
    channel = toolchain.get("channel")
    if not isinstance(channel, str) or not STABLE_CHANNEL.match(channel):
        return [
            f"{path} pins toolchain channel {channel!r}; a stable release is required so "
            f"curve25519-dalek 4.1.3 never compiles its nightly-only AVX-512 backend ({ADVISORY})"
        ]
    return []


def is_backend_config_file(path: str) -> bool:
    if path == SELF_PATH:
        return False
    if CARGO_CONFIG.search(path) or MANIFEST_OR_BUILD.search(path):
        return True
    return path.startswith((".gitea/", ".github/", "scripts/", "deployments/"))


def backend_flag_failures(path: str, text: str) -> list[str]:
    return [
        f"{path}:{number} enables curve25519-dalek's affected AVX-512 backend ({ADVISORY})"
        for number, line in enumerate(text.splitlines(), 1)
        if AVX512_BACKEND_CFG.search(line)
    ]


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
                "remove curve25519-dalek 4.x or renew after review"
            ]
    return []


def self_test() -> list[str]:
    failures: list[str] = []

    def expect(label: str, got: list[str], count: int) -> None:
        if len(got) != count:
            failures.append(f"curve25519-dalek backend self-test: {label} gave {got!r}")

    for version in ("4.1.3", "4.1.4", "4.2.0", "5.1.0", "5.1.1", "5.2.0", "6.0.0", "5.1.0+build.1"):
        if not allowed_version(version):
            failures.append(f"curve25519-dalek backend self-test: {version} was refused")
    for version in (
        "5.0.0",
        "5.0.1",
        "5.1.0-rc.1",
        "4.1.2",
        "4.1.3-rc.1",
        "4.0.0",
        "3.2.0",
        "1.1.0",
        "5.1",
        "",
        "latest",
    ):
        if allowed_version(version):
            failures.append(f"curve25519-dalek backend self-test: {version!r} was admitted")

    valid_lock = (
        'version = 4\n\n'
        '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n\n'
        '[[package]]\nname = "curve25519-dalek"\nversion = "5.1.0"\n'
    )
    expect("4.1.3 alongside 5.1.0", lock_failures("Cargo.lock", valid_lock), 0)
    expect(
        "4.1.3 alongside 5.0.0",
        lock_failures("Cargo.lock", valid_lock.replace('"5.1.0"', '"5.0.0"')),
        1,
    )
    expect("a malformed lockfile", lock_failures("Cargo.lock", "[[package]\n"), 1)

    expect("pinned numeric stable toolchain", toolchain_failures(TOOLCHAIN, '[toolchain]\nchannel = "1.100.0"\n'), 0)
    expect("stable channel", toolchain_failures(TOOLCHAIN, '[toolchain]\nchannel = "stable"\n'), 0)
    expect("nightly channel", toolchain_failures(TOOLCHAIN, '[toolchain]\nchannel = "nightly"\n'), 1)
    expect("dated nightly channel", toolchain_failures(TOOLCHAIN, '[toolchain]\nchannel = "nightly-2026-11-29"\n'), 1)
    expect("beta channel", toolchain_failures(TOOLCHAIN, '[toolchain]\nchannel = "beta"\n'), 1)
    expect("missing toolchain table", toolchain_failures(TOOLCHAIN, 'channel = "1.100.0"\n'), 1)
    expect("malformed toolchain TOML", toolchain_failures(TOOLCHAIN, "[toolchain\n"), 1)

    expect(
        "cargo config enabling avx512",
        backend_flag_failures('.cargo/config.toml', 'rustflags = ["--cfg", \'curve25519_dalek_backend="avx512"\']\n'),
        1,
    )
    expect(
        "script enabling unstable_avx512",
        backend_flag_failures("scripts/build.sh", 'RUSTFLAGS="--cfg curve25519_dalek_backend=\\"unstable_avx512\\""\n'),
        1,
    )
    expect(
        "unquoted avx512 flag",
        backend_flag_failures("Makefile", "RUSTFLAGS=--cfg curve25519_dalek_backend=avx512\n"),
        1,
    )
    expect(
        "safe simd/serial backend flag",
        backend_flag_failures(".cargo/config.toml", 'rustflags = ["--cfg", \'curve25519_dalek_backend="simd"\']\n'),
        0,
    )

    for path in (
        ".cargo/config.toml",
        "Cargo.toml",
        "crates/a/build.rs",
        ".gitea/workflows/ci.yaml",
        "scripts/ci/build.sh",
        "deployments/docker/Dockerfile",
        "Makefile",
    ):
        if not is_backend_config_file(path):
            failures.append(f"curve25519-dalek backend self-test: {path} was skipped")
    for path in (SELF_PATH, "docs/security.md", "crates/a/src/lib.rs"):
        if is_backend_config_file(path):
            failures.append(f"curve25519-dalek backend self-test: {path} should not be scanned")
    for path in ("Cargo.lock", "crates/codewire-desktop/Cargo.lock", "deployments/docker/derp.Cargo.lock"):
        if not LOCKFILE.search(path):
            failures.append(f"curve25519-dalek backend self-test: {path} is not read as a lockfile")

    policy = {"exceptions": [{"advisory_id": ADVISORY, "expires": "2027-01-31"}]}
    expect("exception on its last day", expiry_failures(policy, datetime.date(2027, 1, 31)), 0)
    expect("exception after expiry", expiry_failures(policy, datetime.date(2027, 2, 1)), 1)
    expect("invalid expiry date", expiry_failures({"exceptions": [{"advisory_id": ADVISORY, "expires": "soon"}]}, datetime.date(2026, 11, 29)), 1)
    expect("no exception", expiry_failures({"exceptions": []}, datetime.date(2028, 1, 1)), 0)
    return failures


def check_curve25519_dalek_backend(args: argparse.Namespace) -> int:
    if args.self_test:
        if report("curve25519-dalek backend", self_test()):
            return 1
        print("curve25519-dalek backend: OK (self-test)")
        return 0
    files = git_source_files()
    locks = sorted(path for path in files if LOCKFILE.search(path))
    configs = sorted(path for path in files if is_backend_config_file(path))
    failures = [f"{path} is missing" for path in REQUIRED_LOCKS if path not in locks]
    if TOOLCHAIN not in files:
        failures.append(f"{TOOLCHAIN} is missing")
    else:
        failures.extend(toolchain_failures(TOOLCHAIN, read_text(TOOLCHAIN)))
    for path in locks:
        failures.extend(lock_failures(path, read_text(path)))
    for path in configs:
        try:
            text = read_text(path)
        except UnicodeDecodeError:
            continue
        failures.extend(backend_flag_failures(path, text))
    failures.extend(expiry_failures(read_json(POLICY), datetime.datetime.now(datetime.timezone.utc).date()))
    if report("curve25519-dalek backend", failures):
        return 1
    print(f"curve25519-dalek backend: OK ({len(locks)} lockfiles, {len(configs)} build/config files)")
    return 0
