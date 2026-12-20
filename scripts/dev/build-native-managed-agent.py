#!/usr/bin/env python3
"""Build a source-bound static cw for native guest managed conversations.

The caller supplies a fresh owned output directory and an actual Rust tools
directory. The shared identity producer (scripts/ci/release/cw_release.py)
binds the result: the source digest is taken before the build and rechecked
after it, every compiled input must be digested, and the executable's own
build record must name the explicit effective version, target, compiler and
source. This prepares local artifacts; it never publishes or changes a VM.
A local VM runs its host's architecture: the default x86_64 target serves
Linux hosts, and --target aarch64-unknown-linux-musl serves Apple Silicon Macs
(build it natively on an arm64 Linux host, never under emulation).

C dependencies need a musl C compiler. With the target-prefixed musl gcc on
PATH, rust-lld links directly; without one, cargo-zigbuild and zig (both on
PATH) build and link, as release delivery does.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ci/release"))
import cw_release as release  # noqa: E402

TARGETS = (release.RUNTIME_TARGET, "aarch64-unknown-linux-musl")
# Files Cargo itself keeps in its home: package-cache locks and the cache
# tracker used for automatic cleanup.
CARGO_BOOKKEEPING = (".global-cache", ".package-cache", ".package-cache-mutate")
# A hang guard, not a timing assertion: a cold build takes 758-821 s on an idle
# 16-core workstation and longer under load, so the bound sits well above any
# working build and stops only a stuck one (#3760).
BUILD_HANG_GUARD_SECONDS = 3600


def bounded_build(command, environment, output, timeout):
    """Bound the compiler process group, including its build-script children."""
    process = subprocess.Popen(command, cwd=ROOT, env=environment, stdout=output,
                               stderr=subprocess.STDOUT, start_new_session=True)
    try:
        return process.wait(timeout=timeout)
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            pass
        # The group may outlive its leader, so always stop remaining children.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        raise


def public_cargo_home(target_dir, cargo_cache):
    """One public Cargo home per target directory, holding only source caches.

    rustc sees dependency sources through this home, so keeping its path
    fixed for a target directory keeps Cargo's fingerprints valid from one
    build to the next instead of recompiling every dependency. It holds only
    links to the public registry/ and git/ caches plus Cargo's own lock and
    cache-tracking files: no Cargo config, login or other file ever enters it,
    and anything else there is refused.
    """
    home = target_dir / "native-managed-agent-cargo-home"
    links = {name: cargo_cache / name for name in ("registry", "git") if (cargo_cache / name).is_dir()}
    if not os.path.lexists(home):
        home.mkdir(mode=0o700, parents=True)
        for name, source in links.items():
            (home / name).symlink_to(source, target_is_directory=True)
    info = home.lstat()
    entries = {entry.name: entry for entry in home.iterdir()}
    bookkeeping = {name: entries.pop(name) for name in CARGO_BOOKKEEPING if name in entries}
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700
            or set(entries) != set(links)
            or any(not entries[name].is_symlink() or Path(os.readlink(entries[name])) != source
                   for name, source in links.items())
            or any(not stat.S_ISREG(entry.lstat().st_mode) for entry in bookkeeping.values())):
        raise RuntimeError(f"{home} is not this build's public Cargo home")
    return home


def compiler_route(target, path, private_home):
    """Cargo subcommand and environment for the static musl build.

    A target-prefixed musl gcc keeps the direct rust-lld link. Otherwise
    cargo-zigbuild compiles C dependencies and links with zig, the same as
    release delivery; it keeps its zig caches under a private HOME.
    """
    gcc = target.split("-", 1)[0] + "-linux-musl-gcc"
    if shutil.which(gcc, path=path):
        return ["build"], {"RUSTFLAGS": "-C linker=rust-lld -C target-feature=+crt-static"}
    missing = [tool for tool in ("cargo-zigbuild", "zig") if not shutil.which(tool, path=path)]
    if missing:
        raise RuntimeError(f"the static {target} build needs {gcc}, or cargo-zigbuild and zig, "
                           f"on PATH; missing {', '.join([gcc, *missing])}")
    return ["zigbuild"], {"HOME": str(private_home)}


COMPILER_CACHE_ENV_KEYS = frozenset({
    "RUSTC_WRAPPER", "SCCACHE_CONF", "SCCACHE_DIR", "SCCACHE_CACHE_SIZE",
    "SCCACHE_SERVER_UDS", "SCCACHE_BASEDIRS", "SCCACHE_DIRECT",
    "SCCACHE_BUCKET", "SCCACHE_ENDPOINT", "SCCACHE_REGION",
    "SCCACHE_S3_USE_SSL", "SCCACHE_S3_KEY_PREFIX", "SCCACHE_MULTILEVEL_CHAIN",
    "SCCACHE_MULTILEVEL_WRITE_ERROR_POLICY", "SCCACHE_IGNORE_SERVER_IO_ERROR",
    "AWS_SHARED_CREDENTIALS_FILE", "AWS_PROFILE", "AWS_EC2_METADATA_DISABLED",
})


def compiler_cache_environment(source_env=None):
    """Allowlist only the established sccache compiler-cache projection.

    Mirrors scripts/ci/images/finalize-cw-runtime-source.py: Git overrides,
    signing credentials, proxies, and arbitrary host variables never reach Cargo.
    """
    env = os.environ if source_env is None else source_env
    wrapper = env.get("RUSTC_WRAPPER")
    if not wrapper:
        return {}
    if wrapper != "/usr/local/bin/sccache":
        raise RuntimeError(f"unsupported RUSTC_WRAPPER for managed-agent build: {wrapper}")
    return {key: value for key, value in env.items() if key in COMPILER_CACHE_ENV_KEYS}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rust-tools", type=Path, required=True)
    parser.add_argument("--protoc", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--target", choices=TARGETS, default=release.RUNTIME_TARGET,
                        help="static musl guest target [default: %(default)s]")
    parser.add_argument("--version", help="effective compiled version [default: the workspace version]")
    parser.add_argument("--cargo-cache", type=Path, default=Path.home() / ".cargo",
                        help="public Cargo source cache whose registry/ and git/ are reused [default: ~/.cargo]")
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    if not args.output.is_absolute() or args.output.exists():
        raise RuntimeError("--output must be a fresh absolute owned directory")
    tools = args.rust_tools.resolve(strict=True)
    protoc = args.protoc.resolve(strict=True)
    version = args.version or tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    rustc = release.toolchain_rustc(ROOT, subprocess.check_output([str(tools / "rustc"), "--version"], text=True))
    revision = release.head_revision(ROOT)
    before = release.source_tree_sha256(ROOT)
    args.output.mkdir(mode=0o700, parents=True)
    target_dir = args.target_dir or args.output / "target"
    if not target_dir.is_absolute():
        raise RuntimeError("--target-dir must be absolute")
    # Only public source caches are reused. No ordinary Cargo config or login
    # files enter this task's compiler environment.
    public_cargo = public_cargo_home(target_dir, args.cargo_cache)
    path = str(tools) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin")
    # Keep cargo-zigbuild's generated linker wrapper under target_dir so a fixed
    # container target path produces stable -C linker=... arguments for sccache.
    private_home = target_dir / "zigbuild-home"
    subcommand, route = compiler_route(args.target, path, private_home)
    if subcommand == ["zigbuild"]:
        private_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    environment = {
        "PATH": path,
        "CARGO_HOME": str(public_cargo), "CARGO_TARGET_DIR": str(target_dir),
        "CARGO_BUILD_JOBS": str(args.jobs), "CARGO_INCREMENTAL": "0", "LC_ALL": "C",
        "PROTOC": str(protoc), "SOURCE_DATE_EPOCH": "0", "TZ": "UTC", **route,
        **compiler_cache_environment(),
        # The build record embeds exactly these explicit inputs.
        **release.build_environment(version, revision, before),
    }
    command = [str(tools / "cargo"), *subcommand, "--offline", "--locked", "--profile", "runtime",
               "--target", args.target, "-p", "codewire-cli-bin", "--bin", "cw"]
    log = args.output / "build.log"
    with log.open("wb") as output:
        exit_code = bounded_build(command, environment, output, BUILD_HANG_GUARD_SECONDS)
    if exit_code:
        raise RuntimeError(f"static cw build exit{exit_code}; inspect {log}")
    binary = target_dir / args.target / "runtime/cw"
    data, identity, inputs = release.admit_build(
        ROOT, binary, binary.with_name("cw.d"), args.target, version, revision, before, rustc,
        (target_dir, public_cargo / "registry", public_cargo / "git"), targets=TARGETS)
    destination = args.output / "cw"
    release.write_new(destination, data, 0o500)
    # The image producer's build input: the identity without its size, plus
    # the path of these exact bytes.
    descriptor = {key: value for key, value in identity.items() if key != "size"}
    descriptor["path"] = str(destination)
    path = args.output / "managed-agent-cw.json"
    with tempfile.NamedTemporaryFile(mode="w", dir=args.output, delete=False) as temporary:
        json.dump(descriptor, temporary, indent=2)
        temporary.write("\n")
        temporary.flush()
        os.fsync(temporary.fileno())
        temporary_path = Path(temporary.name)
    temporary_path.chmod(0o600)
    temporary_path.replace(path)
    proof = {"command": command, "exit": exit_code, "package_version": version, "source_revision": revision,
             "source_tree_sha256": before, "compiled_repository_inputs": inputs, "descriptor": str(path),
             "sha256": identity["sha256"], "size": identity["size"], "static_elf": True}
    (args.output / "build-proof.json").write_text(json.dumps(proof, indent=2) + "\n")
    print(json.dumps(proof, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError, KeyError, release.ReleaseError) as error:
        print(f"build-native-managed-agent: {error}", file=sys.stderr)
        sys.exit(1)
