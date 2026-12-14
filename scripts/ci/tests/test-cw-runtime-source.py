#!/usr/bin/env python3
"""Credential-free source/producer component fixtures; no Cargo or Docker.

Git repositories and ELF bytes are synthetic. Transport producer/unpacker
actually run their checked-in Python paths; the synthetic executable never
runs. A successful component fixture is not an observed compiler/image solve.
"""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

source = load("cw_source_test", ROOT / "scripts/ci/images/prepare-cw-source-context.py")
finalizer = load("cw_source_finalizer_test", ROOT / "scripts/ci/images/finalize-cw-runtime-source.py")
driver = load("cw_source_driver_test", ROOT / "scripts/ci/images/build-cw-runtime-source.py")
sys.path.insert(0, str(Path(__file__).parent))
import cw_release_fixtures as fixture  # noqa: E402

FAILURES = (source.Refused, source.release.ReleaseError, OSError, ValueError, KeyError, TypeError)
LEGACY_HEAD_WITNESS = False


def write(path, raw, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(path):
        path.chmod(0o600)
    path.write_bytes(raw)
    path.chmod(mode)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ProducerToolchain(unittest.TestCase):
    def test_the_toolchain_stage_holds_every_component_the_toolchain_file_names(self):
        # Otherwise the rustup proxy downloads them at the producer's first
        # rustc call, inside its 15 s budget (deploy-dev run 22477).
        import tomllib
        toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]
        dockerfile = (ROOT / "images/cw-runtime/Dockerfile").read_text()
        stage = dockerfile.split(" AS cw-toolchain\n", 1)[1].split("\nFROM ", 1)[0]
        line = next(line for line in stage.splitlines() if "rustup component add" in line)
        self.assertIn(f"--toolchain {toolchain['channel']} ", line)
        for component in toolchain.get("components", []):
            self.assertIn(f" {component}", line, component)


class CachedTarget(unittest.TestCase):
    """The producer's cached target folder keeps third-party units only."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cw-target-test-", dir=ROOT / ".tmp")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "target"
        self.source = Path(self.temporary.name) / "source"
        write(self.source / "Cargo.lock", b"lock one\n")
        write(self.source / "rust-toolchain.toml", b"[toolchain]\n")

    def stamp(self, rustc="rustc 1.99.0", profile="runtime"):
        return finalizer.target_stamp(self.source, rustc, profile)

    def populate(self):
        units = {}
        for unit_root in (self.root / "runtime", self.root / finalizer.source.TARGET / "runtime"):
            for name in (".fingerprint/codewire-proto-0123456789abcdef", ".fingerprint/serde-0123456789abcdef",
                         "build/codewire-proto-0123456789abcdef/out", "build/ring-0123456789abcdef/out",
                         "build/codewire-cli-bin/0123456789abcdef/out/cw",
                         "build/codewire-cli-bin/0123456789abcdef/fingerprint/bin-cw",
                         "build/serde/0123456789abcdef/out/libserde.rlib",
                         "deps/libcodewire_cli-0123456789abcdef.rlib", "deps/codewire_cli-0123456789abcdef.d",
                         "deps/cw-0123456789abcdef", "deps/libserde-0123456789abcdef.rlib", "cw", "cw.d"):
                write(unit_root / name, b"unit")
                units[unit_root / name] = not (name.startswith((".fingerprint/codewire", "build/codewire",
                                                                "deps/libcodewire", "deps/codewire", "deps/cw-"))
                                               or name in ("cw", "cw.d"))
        return units

    def test_a_new_folder_is_cold_and_stamped(self):
        self.assertEqual(finalizer.prepare_target(self.root, self.stamp(), "runtime"), "cold")
        self.assertEqual((self.root / finalizer.TARGET_STAMP).read_text(encoding="ascii"), self.stamp())

    def test_a_warm_folder_keeps_only_third_party_units(self):
        finalizer.prepare_target(self.root, self.stamp(), "runtime")
        units = self.populate()
        self.assertEqual(finalizer.prepare_target(self.root, self.stamp(), "runtime"), "warm")
        for path, kept in units.items():
            self.assertEqual(path.exists(), kept, path)

    def test_a_changed_lockfile_toolchain_or_profile_empties_the_folder(self):
        for change in ("lock", "rustc", "profile"):
            with self.subTest(change=change):
                write(self.source / "Cargo.lock", b"lock one\n")
                finalizer.prepare_target(self.root, self.stamp(), "runtime")
                units = self.populate()
                if change == "lock":
                    write(self.source / "Cargo.lock", b"lock two\n")
                    stamp = self.stamp()
                elif change == "rustc":
                    stamp = self.stamp(rustc="rustc 1.100.0")
                else:
                    stamp = self.stamp(profile="release")
                self.assertEqual(finalizer.prepare_target(self.root, stamp, "runtime"), "cold")
                self.assertFalse(any(path.exists() for path in units), change)

    def test_the_producer_pins_the_builders_sized_cargo_jobs_and_mounts_the_cache(self):
        # The trusted builder's 16 GiB guest runs two steps at once, sized for 8
        # Cargo jobs each (infra ci-buildkit/builder.yaml, infra#1534).
        trusted = (ROOT / "scripts/ci/setup/trusted-buildkit.sh").read_text()
        self.assertIn("readonly TRUSTED_BUILDKIT_CARGO_BUILD_JOBS=8\n", trusted)
        self.assertIn("readonly TRUSTED_BUILDKIT_CW_PRODUCER_JOBS=8\n", trusted)
        dockerfile = (ROOT / "images/cw-runtime/Dockerfile").read_text()
        self.assertEqual(dockerfile.count(
            "--mount=type=cache,id=codewire-cw-producer-target-v1,target=/tmp/cargo-target,sharing=locked"), 1)
        self.assertEqual(dockerfile.count(
            "--mount=type=cache,id=codewire-cw-producer-zig-cache-v1,target=/var/cache/zig,sharing=shared"), 1)
        self.assertIn("ZIG_GLOBAL_CACHE_DIR=/var/cache/zig", dockerfile)
        self.assertEqual(str(finalizer.TARGET_ROOT), "/tmp/cargo-target")

    def test_cargo_environment_admits_only_bounded_zig_and_sccache_size(self):
        model = {"version": "0.1.0", "source": {"revision": "a" * 40, "source_tree_sha256": "b" * 64}}
        with mock.patch.dict(os.environ, {"ZIG_GLOBAL_CACHE_DIR": "/var/cache/zig", "SCCACHE_CACHE_SIZE": "30G"}, clear=True):
            env = finalizer.cargo_environment(model, Path("/tmp/home"))
            self.assertEqual(env["ZIG_GLOBAL_CACHE_DIR"], "/var/cache/zig")
            self.assertEqual(env["SCCACHE_CACHE_SIZE"], "30G")
        with mock.patch.dict(os.environ, {"ZIG_GLOBAL_CACHE_DIR": "/tmp/evil"}, clear=True):
            with self.assertRaises(finalizer.source.asset.Refused):
                finalizer.cargo_environment(model, Path("/tmp/home"))
        with mock.patch.dict(os.environ, {"SCCACHE_CACHE_SIZE": "30G;rm -rf /"}, clear=True):
            with self.assertRaises(finalizer.source.asset.Refused):
                finalizer.cargo_environment(model, Path("/tmp/home"))


class Source(unittest.TestCase):
    def setUp(self):
        self.bytecode = mock.patch.dict(os.environ, {"PYTHONDONTWRITEBYTECODE": "1"})
        self.bytecode.start()
        self.addCleanup(self.bytecode.stop)
        self.temporary = tempfile.TemporaryDirectory(prefix="cw-source-test-", dir=ROOT / ".tmp")
        self.base = Path(self.temporary.name)
        self.repo = self.base / "selected"
        self.repo.mkdir()
        for name in source.PREREQUISITES:
            write(self.repo / name, (ROOT / name).read_bytes(), 0o755 if os.access(ROOT / name, os.X_OK) else 0o644)
        # Exercise the actual shared source contract; this fixture adds no
        # producer inputs that production omitted.
        write(self.repo / "crates/demo/src/lib.rs", b"pub fn demo() {}\n")
        write(self.repo / "crates/demo/src/empty.rs", b"")
        write(self.repo / "Cargo.toml", b'[workspace]\nmembers = ["crates/demo"]\n')
        write(self.repo / "Cargo.lock", b"version = 4\n")
        write(self.repo / "rust-toolchain.toml", b'[toolchain]\nchannel = "1.93.0"\n')
        write(self.repo / ".gitignore", b"target/\n.tmp/\n")
        write(self.repo / "README.md", b"retained Git object, not a compiler input\n")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.invalid", "commit", "-q", "-m", "fixture")
        self.revision = self.git("rev-parse", "HEAD").strip().decode()
        self.output = self.base / "capsule"

    def tearDown(self):
        for module in (source, finalizer.source, driver.source, driver.finalizer.source):
            module.asset.STOP = None
            module.DEADLINE = None
        self.temporary.cleanup()

    def git(self, *args, input_bytes=None):
        return source.git(self.repo, list(args), input_bytes)

    def prepare(self, output=None, profile="ci", version=fixture.VERSION):
        return source.prepare(self.repo, self.revision, profile, version, output or self.output)

    def admits(self, capsule, request_sha=None):
        return source.admit(capsule.path / "source", capsule.path / "git", capsule.path / "request.json",
                            request_sha or capsule.outputs["request.json"].sha256)

    def test_real_git_closure_exact_digest_and_deterministic_context(self):
        with self.prepare() as first, self.prepare(self.base / "again") as second:
            self.assertEqual(first.outputs["request.json"].data, second.outputs["request.json"].data)
            self.assertEqual(first.outputs["git/index"].data, second.outputs["git/index"].data)
            self.assertEqual(first.model["source"]["revision"], self.revision)
            self.assertFalse((first.path / "source/README.md").exists())
            for _ in range(2):
                first.revalidate()
            with self.admits(first) as admitted:
                admitted.revalidate()
                self.assertEqual(admitted.model["source"], first.model["source"])
                self.assertEqual(admitted.files["source/crates/demo/src/empty.rs"].data, b"")
            self.assertNotIn(str(self.base).encode(), first.outputs["request.json"].data)

    def test_normal_python_imports_preserve_sealed_source_and_caller_flag(self):
        environment = {key: value for key, value in os.environ.items() if key != "PYTHONDONTWRITEBYTECODE"}
        # Normal imports write bytecode, here into a prefix tree that mirrors
        # each source's path, never into the checkout (#3071). The prefix
        # shows what was compiled: the host driver, never the sealed source.
        prefix = self.base / "pycache"
        environment["PYTHONPYCACHEPREFIX"] = str(prefix)

        def cached(directory):
            return list((prefix / directory.resolve().relative_to("/")).rglob("*.pyc"))
        with self.prepare() as capsule:
            selected = capsule.path / "source"
            script = selected / "scripts/ci/images/finalize-cw-runtime-source.py"
            result = subprocess.run([sys.executable, str(script), "--help"], cwd=selected,
                                    env=environment, capture_output=True, timeout=600)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(list(selected.rglob("__pycache__")), [])
            capsule.revalidate()
            program = r"""
import importlib.util, sys
from pathlib import Path
assert sys.dont_write_bytecode is False
root, capsule = (Path(value) for value in sys.argv[1:3])
spec = importlib.util.spec_from_file_location('normal_host_driver', root / 'scripts/ci/images/build-cw-runtime-source.py')
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
assert sys.dont_write_bytecode is False
module = driver.load('normal_selected_finalizer', capsule / 'source/scripts/ci/images/finalize-cw-runtime-source.py')
assert sys.dont_write_bytecode is False
with module.source.admit(capsule / 'source', capsule / 'git', capsule / 'request.json', sys.argv[3]) as held:
    held.revalidate()
assert sys.dont_write_bytecode is False
assert not list((capsule / 'source').rglob('__pycache__'))
print('normal-default-cli-and-library-source-unchanged/flag-restored')
"""
            result = subprocess.run([sys.executable, "-c", program, str(ROOT), str(capsule.path),
                                     capsule.outputs["request.json"].sha256], cwd=selected,
                                    env=environment, capture_output=True, timeout=600)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(result.stdout, b"normal-default-cli-and-library-source-unchanged/flag-restored\n")
            self.assertTrue(cached(ROOT / "scripts/ci/images"), "the host driver's import wrote no bytecode")
            self.assertEqual(cached(capsule.path), [])
            capsule.revalidate()

    def test_edited_worktree_and_stage_zero_index_are_not_head_relabels(self):
        with self.prepare() as first:
            before = first.model["source"]["source_tree_sha256"]
        write(self.repo / "crates/demo/src/lib.rs", b"pub fn edited() {}\n")
        self.git("add", "crates/demo/src/lib.rs")
        write(self.repo / "crates/demo/src/added.rs", b"pub fn untracked() {}\n")
        with self.prepare(self.base / "edited") as second:
            self.assertEqual(second.model["source"]["revision"], self.revision)
            self.assertNotEqual(second.model["source"]["source_tree_sha256"], before)
            self.assertIn("crates/demo/src/added.rs", second.model["digest_inputs"])
            self.assertEqual(second.index, source.normalized_index(source.index_entries(self.git("ls-files", "--stage", "-z"))))
            with self.admits(second) as admitted:
                admitted.revalidate()

    def test_legacy_head_stub_never_becomes_real_git_provenance(self):
        with self.prepare() as capsule:
            # Remove one actual HEAD tree object, preserving HEAD/index/source
            # strings. Existing digest/HEAD helpers do not validate that object.
            oid = capsule.model["source"]["git_tree"]
            missing = capsule.path / f"git/objects/{oid[:2]}/{oid[2:]}"
            missing.unlink()
            with self.assertRaises(FAILURES):
                if LEGACY_HEAD_WITNESS:
                    with source.git_scope(capsule.path / "git", capsule.path / "source"):
                        capsule.selected.head_revision(capsule.path / "source")
                        capsule.selected.source_tree_sha256(capsule.path / "source")
                else:
                    with self.admits(capsule):
                        pass

    def test_source_git_local_configuration_hooks_and_credentials_are_not_copied(self):
        canary = b"SYNTHETIC_GIT_PRIVATE_NEVER_COPY"
        config = self.repo / ".git/config"
        write(config, config.read_bytes() + b"\n[credential]\n\thelper = " + canary + b"\n")
        write(self.repo / ".git/hooks/synthetic", canary)
        write(self.repo / ".git/info/exclude", canary + b"\n")
        with self.prepare() as capsule:
            self.assertEqual(set(os.listdir(capsule.path / "git")), {"HEAD", "index", "shallow", "objects", "refs"})
            self.assertFalse(any(canary in held.data for held in capsule.outputs.values()))
            with self.admits(capsule) as admitted:
                admitted.revalidate()

    def test_unresolved_or_foreign_index_refuses_before_capsule(self):
        blob = self.git("rev-parse", "HEAD:crates/demo/src/lib.rs").strip().decode()
        entries = f"0 {'0' * 40}\tcrates/demo/src/lib.rs\0".encode()
        entries += f"100644 {blob} 1\tcrates/demo/src/lib.rs\0".encode()
        self.git("update-index", "-z", "--index-info", input_bytes=entries)
        with self.assertRaises(FAILURES):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_missing_or_undigested_producer_prerequisite_refuses(self):
        path = self.repo / "scripts/ci/release/cw_release.py"
        original = (ROOT / "scripts/ci/release/cw_release.py").read_bytes()
        omitted = b'"scripts/ci/images/build-cw-runtime-source.py",'
        self.assertEqual(original.count(omitted), 1)
        write(path, original.replace(omitted, b"", 1))
        with self.assertRaises(FAILURES):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_symlink_hardlink_writable_and_missing_source_refusals(self):
        path = self.repo / "crates/demo/src/lib.rs"
        raw = path.read_bytes()
        for kind in ("symlink", "hardlink", "writable", "missing"):
            with self.subTest(kind=kind):
                if os.path.lexists(path):
                    path.unlink()
                external = self.base / ("external-" + kind)
                write(external, raw)
                if kind == "symlink":
                    path.symlink_to(external)
                elif kind == "hardlink":
                    os.link(external, path)
                elif kind == "writable":
                    write(path, raw, 0o666)
                with self.assertRaises(FAILURES):
                    self.prepare()
                self.assertFalse(self.output.exists())
        write(path, raw)

    def test_original_and_capsule_replacement_or_extra_leaf_refuse(self):
        with self.prepare() as capsule:
            write(self.repo / "crates/demo/src/lib.rs", b"pub fn replacement() {}\n")
            with self.assertRaises(FAILURES):
                capsule.revalidate()
        with self.prepare(self.base / "second") as capsule:
            write(capsule.path / "source/extra", b"not admitted\n")
            with self.assertRaises(FAILURES):
                capsule.revalidate()
            with self.assertRaises(FAILURES):
                self.admits(capsule)

    def test_request_pin_canonical_type_target_profile_and_full_inventory(self):
        with self.prepare() as capsule:
            original = capsule.outputs["request.json"].data
            with self.assertRaises(FAILURES):
                self.admits(capsule, "0" * 64)
            for changes in ({"target": "aarch64-unknown-linux-gnu"}, {"profile": "dev"},
                            {"version": True}, {"extra": 1}, {"prerequisites": []},
                            {"source": capsule.model["source"] | {"object_count": True}},
                            {"source": capsule.model["source"] | {"index_sha256": "0" * 64}}):
                with self.subTest(changes=changes):
                    raw = source.release.canonical(capsule.model | changes)
                    write(capsule.path / "request.json", raw, 0o400)
                    with self.assertRaises(FAILURES):
                        self.admits(capsule, sha(raw))
            for raw in (b" " + original, original.replace(b'"target":', b'"target":"x","target":', 1), b"[]\n"):
                write(capsule.path / "request.json", raw, 0o400)
                with self.assertRaises(FAILURES):
                    self.admits(capsule, sha(raw))

    def test_wrong_selected_revision_profile_version_and_existing_output(self):
        for revision, profile, version in (("0" * 40, "ci", fixture.VERSION), (self.revision, "dev", fixture.VERSION),
                                         (self.revision, "ci", ""), (self.revision, "ci", "bad/version")):
            with self.subTest(profile=profile, version=version):
                with self.assertRaises(FAILURES):
                    source.prepare(self.repo, revision, profile, version, self.output)
                self.assertFalse(self.output.exists())
        self.output.mkdir()
        write(self.output / "sentinel", b"preserve\n")
        with self.assertRaises(FAILURES):
            self.prepare()
        self.assertEqual((self.output / "sentinel").read_bytes(), b"preserve\n")

    def test_git_object_byte_and_type_admission(self):
        with self.prepare() as capsule:
            oid = capsule.model["source"]["git_tree"]
            path = capsule.path / f"git/objects/{oid[:2]}/{oid[2:]}"
            write(path, b"not a loose Git object", 0o400)
            with self.assertRaises(FAILURES):
                self.admits(capsule)

    def test_capture_and_current_source_read_the_git_closure_in_one_batch(self):
        # #2990: one Git process per object made a reopen of the repository
        # spend 66 of 101 s starting Git under load.
        reads = []
        real = subprocess.Popen

        def counted(command, *args, **kwargs):
            if command[:2] == ["/usr/bin/git", "--no-optional-locks"] and command[2] == "cat-file":
                reads.append(command[3])
            return real(command, *args, **kwargs)
        with mock.patch.object(source.subprocess, "Popen", side_effect=counted):
            with self.prepare() as capsule:
                objects = capsule.model["objects"]
                self.assertEqual(reads.count("--batch"), 1)
                current = source.CurrentSource(self.repo, capsule.model, self.revision)
                current.close()
        self.assertGreater(len(objects), 8)
        self.assertEqual(reads.count("--batch"), 2)
        self.assertEqual(set(reads), {"--batch", "commit"})

    def test_git_closure_batch_refuses_missing_and_mistyped_objects(self):
        index = source.index_entries(self.git("ls-files", "--stage", "-z"))
        _, objects = source.head_objects(self.repo, self.revision, index)
        read = {oid: (kind, size) for oid, kind, _, size in source.object_closure(self.repo, objects)}
        self.assertEqual({oid: kind for oid, (kind, _) in read.items()}, objects)
        blob = next(oid for oid, kind in sorted(objects.items()) if kind == "blob")
        self.assertEqual(read[blob][1], len(self.git("cat-file", "blob", blob)))
        for changed in ({**objects, blob: "tree"}, {**objects, "0" * 40: "blob"}):
            with self.subTest(changed=len(changed)), self.assertRaises(source.Refused):
                list(source.object_closure(self.repo, changed))

    def test_git_overrides_and_ambient_credentials_do_not_reach_cargo(self):
        projection = source.git_environment()
        self.assertEqual((projection["GIT_CONFIG_KEY_3"], projection["GIT_CONFIG_VALUE_3"]), ("maintenance.auto", "false"))
        self.assertEqual((projection["GIT_CONFIG_KEY_4"], projection["GIT_CONFIG_VALUE_4"]), ("gc.auto", "0"))
        with self.prepare() as capsule:
            ambient = {"GIT_DIR": "/wrong", "GIT_CONFIG_COUNT": "99", "HTTP_PROXY": "http://invalid",
                       "SYNTHETIC_PROVIDER_SECRET": "CANARY", "RUSTC_WRAPPER": "/usr/local/bin/sccache",
                       "SCCACHE_DIRECT": "false", "CODEWIRE_VERSION": "unselected"}
            with mock.patch.dict(os.environ, ambient):
                environment = finalizer.cargo_environment(capsule.model, self.base)
            self.assertFalse(any(key.startswith("GIT_") for key in environment))
            self.assertNotIn("HTTP_PROXY", environment)
            self.assertNotIn("SYNTHETIC_PROVIDER_SECRET", environment)
            self.assertEqual(environment["CODEWIRE_VERSION"], fixture.VERSION)
            self.assertEqual(environment["RUSTC_WRAPPER"], "/usr/local/bin/sccache")
            self.assertEqual(environment["SCCACHE_DIRECT"], "false")
            self.assertIn("--profile", finalizer.command("ci"))
            self.assertIn("--release", finalizer.command("release"))
            self.assertNotIn("--profile", finalizer.command("release"))
            # Every image producer: the runtime profile, owning its whole
            # worker; the release producer keeps its bound.
            runtime_command = finalizer.command("runtime")
            self.assertEqual(runtime_command[runtime_command.index("--profile") + 1], "runtime")
            self.assertNotIn("--release", runtime_command)
            jobs = finalizer.cargo_jobs()
            self.assertTrue(2 <= int(jobs) <= finalizer.MAX_JOBS, jobs)
            self.assertEqual(runtime_command[runtime_command.index("--jobs") + 1], jobs)
            release_command = finalizer.command("release")
            self.assertEqual(release_command[release_command.index("--jobs") + 1], jobs)
            # The job count follows the machine and can be pinned, within bounds.
            for size, expected in (((8, 15), "5"), ((33, 56), "16"), ((2, 3), "2"), ((64, 0), "2")):
                with mock.patch.object(finalizer, "machine", return_value=size):
                    self.assertEqual(finalizer.cargo_jobs(), expected, size)
            with mock.patch.dict(os.environ, {"CODEWIRE_CARGO_JOBS": "24"}):
                self.assertEqual(finalizer.cargo_jobs(), "24")
            # A remote builder runs the producer on another machine than the job
            # that verifies its receipt. Sized per machine, the two commands
            # differ; the job's pinned count gives both the same command.
            def command_on(size):
                with mock.patch.object(finalizer, "machine", return_value=size):
                    return finalizer.command("runtime")
            with mock.patch.dict(os.environ, {"CODEWIRE_CARGO_JOBS": ""}):
                del os.environ["CODEWIRE_CARGO_JOBS"]
                self.assertNotEqual(command_on((61, 23)), command_on((8, 15)))
            with mock.patch.dict(os.environ, {"CODEWIRE_CARGO_JOBS": "7"}):
                self.assertEqual(command_on((61, 23)), command_on((8, 15)))
            for refused in ("0", "33", "08", "x", ""):
                with mock.patch.dict(os.environ, {"CODEWIRE_CARGO_JOBS": refused}):
                    with self.assertRaises(Exception):
                        finalizer.cargo_jobs()

    def build_bytes(self, capsule, record_changes=None):
        model = capsule.model
        values = {"version": model["version"], "revision": self.revision,
                  "tree": model["source"]["source_tree_sha256"], "rustc": fixture.RUSTC}
        values.update(record_changes or {})
        raw = fixture.executable(source.TARGET, **values)
        target = self.base / "target"
        cargo = self.base / "cargo"
        binary, depinfo = target / "cw", target / "cw.d"
        write(binary, raw, 0o500)
        write(depinfo, (str(binary) + ": " + str(capsule.path / "source/crates/demo/src/lib.rs") + "\n").encode(), 0o400)
        log = self.base / "compile.log"
        write(log, b"synthetic admission only: no compiler or executable ran\n", 0o400)
        result = {"command": finalizer.command(model["profile"]), "exit": 0, "elapsed_seconds": 0,
                  "log": str(log), "log_sha256": sha(log.read_bytes()), "timed_out": False, "interrupted": False,
                  "unexpected_family": False, "cleanup_unknown": False}
        return binary, depinfo, target, cargo, result

    def test_selected_descriptor_capacity_matches_real_held_members_and_mocked_limits(self):
        real_limit = finalizer.resource.getrlimit(finalizer.resource.RLIMIT_NOFILE)
        with self.prepare() as capsule, self.admits(capsule) as admitted:
            expected = sum(len(held.parent.fds) + 1 for held in admitted.files.values())
            expected += finalizer.CAPSULE_NOFILE_HEADROOM
            pin = capsule.outputs["request.json"].sha256
            with mock.patch.object(finalizer, "SOURCE_ROOT", capsule.path / "source"), \
                    mock.patch.object(finalizer, "GIT_ROOT", capsule.path / "git"), \
                    mock.patch.object(finalizer, "REQUEST", capsule.path / "request.json"):
                hard = expected + 1024
                cases = ((expected + 1, hard, False), (expected, hard, False),
                         (64, hard, True), (64, finalizer.resource.RLIM_INFINITY, True),
                         (finalizer.resource.RLIM_INFINITY, finalizer.resource.RLIM_INFINITY, False))
                for soft, selected_hard, raises in cases:
                    with self.subTest(soft=soft, hard=selected_hard), \
                            mock.patch.object(finalizer.resource, "getrlimit", side_effect=
                                              [(soft, selected_hard), (expected, selected_hard)]), \
                            mock.patch.object(finalizer.resource, "setrlimit") as changed:
                        self.assertEqual(finalizer.prepare_descriptor_capacity(pin), expected)
                        if raises:
                            changed.assert_called_once_with(finalizer.resource.RLIMIT_NOFILE,
                                                            (expected, selected_hard))
                        else:
                            changed.assert_not_called()
                admitted.revalidate()
                capsule.revalidate()
        self.assertEqual(finalizer.resource.getrlimit(finalizer.resource.RLIMIT_NOFILE), real_limit)

    def test_descriptor_preflight_pin_and_schema_refuse_without_limit_effect(self):
        real_limit = finalizer.resource.getrlimit(finalizer.resource.RLIMIT_NOFILE)
        with self.prepare() as capsule, \
                mock.patch.object(finalizer, "SOURCE_ROOT", capsule.path / "source"), \
                mock.patch.object(finalizer, "GIT_ROOT", capsule.path / "git"), \
                mock.patch.object(finalizer, "REQUEST", capsule.path / "request.json"), \
                mock.patch.object(finalizer.resource, "getrlimit") as observed, \
                mock.patch.object(finalizer.resource, "setrlimit") as changed:
            pin = capsule.outputs["request.json"].sha256
            for rejected in ("0" * 64, "bad", True):
                with self.subTest(pin=rejected), self.assertRaises(FAILURES):
                    finalizer.prepare_descriptor_capacity(rejected)
            altered = copy.deepcopy(capsule.model)
            altered["profile"] = "caller-invented-profile"
            raw = source.release.canonical(altered)
            write(capsule.path / "request.json", raw, 0o400)
            with self.assertRaises(FAILURES):
                finalizer.prepare_descriptor_capacity(sha(raw))
            observed.assert_not_called()
            changed.assert_not_called()
        self.assertEqual(finalizer.resource.getrlimit(finalizer.resource.RLIMIT_NOFILE), real_limit)

    def test_descriptor_preflight_insufficient_or_diverged_limits_never_reach_admit_or_effects(self):
        real_limit = finalizer.resource.getrlimit(finalizer.resource.RLIMIT_NOFILE)
        with self.prepare() as capsule, self.admits(capsule) as admitted:
            required = sum(len(held.parent.fds) + 1 for held in admitted.files.values())
            required += finalizer.CAPSULE_NOFILE_HEADROOM
            pin = capsule.outputs["request.json"].sha256
            cases = (([(64, required - 1)], False),
                     ([(64, required + 1024), (required - 1, required + 1024)], True),
                     ([(64, required + 1024), (required, required + 1025)], True),
                     ([(True, required + 1024)], False),
                     ([(64, -2)], False))
            with mock.patch.object(finalizer, "SOURCE_ROOT", capsule.path / "source"), \
                    mock.patch.object(finalizer, "GIT_ROOT", capsule.path / "git"), \
                    mock.patch.object(finalizer, "REQUEST", capsule.path / "request.json"):
                for limits, raises in cases:
                    with self.subTest(limits=limits), mock.patch.object(finalizer.signal, "signal"), \
                            mock.patch.object(finalizer.owner, "arm_custody"), \
                            mock.patch.object(finalizer.resource, "getrlimit", side_effect=limits), \
                            mock.patch.object(finalizer.resource, "setrlimit") as changed, \
                            mock.patch.object(finalizer.source, "admit") as full_admit, \
                            mock.patch.object(finalizer.owner, "admit_output") as output, \
                            mock.patch.object(finalizer.subprocess, "check_output") as rustc, \
                            mock.patch.object(finalizer.owner, "run_owned") as compile_command, \
                            mock.patch.object(finalizer, "finalize") as export, \
                            contextlib.redirect_stdout(io.StringIO()) as stdout, \
                            self.assertRaises(FAILURES):
                        finalizer.main(["--request-sha256", pin])
                    for effect in (full_admit, output, rustc, compile_command, export):
                        effect.assert_not_called()
                    self.assertEqual(stdout.getvalue(), "")
                    if raises:
                        changed.assert_called_once_with(finalizer.resource.RLIMIT_NOFILE,
                                                        (required, limits[0][1]))
                    else:
                        changed.assert_not_called()
                    self.assertEqual(finalizer._DIAGNOSTIC["phase"], "capsule")
                    self.assertIsNone(finalizer._DIAGNOSTIC["source_held_files_at_admit"])
                    self.assertIsNone(finalizer._DIAGNOSTIC["source_held_fds_at_admit"])
        self.assertEqual(finalizer.resource.getrlimit(finalizer.resource.RLIMIT_NOFILE), real_limit)

    def test_full_capsule_reread_refuses_replacement_after_mocked_capacity_raise(self):
        real_limit = finalizer.resource.getrlimit(finalizer.resource.RLIMIT_NOFILE)
        with self.prepare() as capsule, self.admits(capsule) as admitted:
            required = sum(len(held.parent.fds) + 1 for held in admitted.files.values())
            required += finalizer.CAPSULE_NOFILE_HEADROOM
            pin = capsule.outputs["request.json"].sha256
            with mock.patch.object(finalizer, "SOURCE_ROOT", capsule.path / "source"), \
                    mock.patch.object(finalizer, "GIT_ROOT", capsule.path / "git"), \
                    mock.patch.object(finalizer, "REQUEST", capsule.path / "request.json"), \
                    mock.patch.object(finalizer.resource, "getrlimit", side_effect=
                                      [(64, required + 1024), (required, required + 1024)]), \
                    mock.patch.object(finalizer.resource, "setrlimit") as changed:
                self.assertEqual(finalizer.prepare_descriptor_capacity(pin), required)
                changed.assert_called_once_with(finalizer.resource.RLIMIT_NOFILE, (required, required + 1024))
            # Capacity is never authority: the original full reader still
            # detects replaced source bytes and a changed externally pinned request.
            target = capsule.path / "source/crates/demo/src/lib.rs"
            original = target.read_bytes()
            write(target, b"pub fn replacement() {}\n", 0o444)
            with self.assertRaises(FAILURES):
                with self.admits(capsule):
                    pass
            write(target, original, 0o444)
            replacement = copy.deepcopy(capsule.model)
            replacement["version"] = "0.0.0-replacement"
            write(capsule.path / "request.json", source.release.canonical(replacement), 0o400)
            with self.assertRaises(FAILURES):
                with self.admits(capsule, pin):
                    pass
        self.assertEqual(finalizer.resource.getrlimit(finalizer.resource.RLIMIT_NOFILE), real_limit)

    def test_actual_shared_admission_transport_export_and_no_execution(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            with self.admits(capsule) as admitted:
                receipt = finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result,
                                             self.base / "export", target, cargo)
                self.assertEqual(receipt["repository_input_count"], 1)
                self.assertEqual(receipt["source"]["revision"], self.revision)
                self.assertIs(receipt["cache_qualified"], False)
            checked = finalizer.verify_export(self.base / "export", capsule.model, capsule.outputs["request.json"].sha256)
            self.assertEqual(checked["payload"]["sha256"], sha(binary.read_bytes()))
            self.assertEqual((self.base / "export/cw.d").read_bytes(), depinfo.read_bytes())
            self.assertEqual((self.base / "export/cw").read_bytes(), binary.read_bytes())
            self.assertEqual(set(os.listdir(self.base / "export")), finalizer.FILES)

    def test_explicit_owned_docker_route_keeps_the_fixed_producer_suffix(self):
        with driver.prepare_plan(self.repo, self.revision, "ci", fixture.VERSION, self.base / "owned-route") as prepared:
            fixed = driver.producer_arguments(prepared.capsule, prepared.path)
            driver.admit_solve_command(["/owned/fixture/bin/docker", "buildx", "build", *fixed], fixed)
            for binary in ("/owned/../bin/docker", "./docker", "/owned/bin/other"):
                with self.subTest(binary=binary), self.assertRaises(FAILURES):
                    driver.admit_solve_command([binary, "buildx", "build", *fixed], fixed)
            with self.assertRaises(FAILURES):
                driver.admit_solve_command(["/owned/bin/docker", "buildx", "bake", *fixed], fixed)

    def test_failed_cancelled_unknown_and_wrong_record_no_producer_receipt(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            with self.admits(capsule) as admitted:
                for changes in ({"exit": 1}, {"exit": False}, {"interrupted": True}, {"cleanup_unknown": True},
                                {"timed_out": True}, {"unexpected_family": True}, {"command": ["cargo", "build"]},
                                {"elapsed_seconds": float("nan")}, {"elapsed_seconds": True},
                                {"elapsed_seconds": 10801}, {"extra": None}):
                    with self.subTest(changes=changes), self.assertRaises(FAILURES):
                        finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result | changes,
                                           self.base / "export", target, cargo)
                    self.assertFalse((self.base / "export").exists())
                raw = fixture.executable(source.TARGET, revision=self.revision,
                                         tree=capsule.model["source"]["source_tree_sha256"], version="v9.9.9")
                write(binary, raw, 0o500)
                with self.assertRaises(FAILURES):
                    finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result,
                                       self.base / "export", target, cargo)
                self.assertFalse((self.base / "export").exists())

    def test_depinfo_undigested_or_foreign_input_and_compiler_pin_refuse(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            with self.admits(capsule) as admitted:
                for path in (self.base / "foreign.rs", capsule.path / "source/README.md"):
                    write(depinfo, (str(binary) + ": " + str(path) + "\n").encode(), 0o400)
                    with self.assertRaises(FAILURES):
                        finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result,
                                           self.base / "export", target, cargo)
                    self.assertFalse((self.base / "export").exists())
                with self.assertRaises(FAILURES):
                    finalizer.finalize(admitted, binary, depinfo, "rustc 1.92.0 (wrong)", result,
                                       self.base / "export", target, cargo)

    def test_canonical_host_finish_binds_metadata_log_assets_and_refusals(self):
        with driver.prepare_plan(self.repo, self.revision, "ci", fixture.VERSION, self.base / "task") as prepared:
            capsule = prepared.capsule
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            with self.admits(capsule) as admitted:
                finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result, prepared.path / "assets", target, cargo)
            build_log = prepared.path / "build.log"
            write(build_log, b"synthetic solve metadata, no Docker ran\n", 0o400)
            arguments = driver.producer_arguments(capsule, prepared.path)
            result = result | {"command": ["/usr/bin/docker", "buildx", "build", "--builder", "owned", *arguments],
                               "log": str(build_log), "log_sha256": sha(build_log.read_bytes())}
            metadata = prepared.path / "metadata.json"
            write(metadata, source.release.canonical({"buildx.build.ref": "owned/owned-node/" + "a" * 24}), 0o400)
            for changes in ({"exit": 1}, {"exit": False}, {"interrupted": True}, {"cleanup_unknown": True}):
                with self.assertRaises(FAILURES):
                    driver.finish(prepared, result | changes, "owned")
                self.assertFalse((prepared.path / "build.json").exists())
            with self.assertRaises(FAILURES):
                driver.finish(prepared, result, "another")
            self.assertFalse((prepared.path / "build.json").exists())
            receipt = driver.finish(prepared, result, "owned")
            self.assertEqual(receipt["build_ref"], "owned/owned-node/" + "a" * 24)
            self.assertIs(receipt["cache_qualified"], False)
            self.assertIs(receipt["image_qualified"], False)

    def test_metadata_binds_builder_without_inventing_its_node_name(self):
        for node in ("owned-node", "owned0"):
            raw = source.release.canonical({"buildx.build.ref": "owned/" + node + "/" + "a" * 24})
            self.assertEqual(driver.metadata_reference(raw, "owned"), "owned/" + node + "/" + "a" * 24)
            with self.assertRaises(FAILURES):
                driver.metadata_reference(raw, "another")

    def completed_task(self, name="task"):
        """Actual admission of synthetic bytes, never a claimed Docker solve."""
        with driver.prepare_plan(self.repo, self.revision, "ci", fixture.VERSION, self.base / name) as prepared:
            capsule = prepared.capsule
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            with self.admits(capsule) as admitted:
                finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result,
                                   prepared.path / "assets", target, cargo)
            log = prepared.path / "build.log"
            write(log, b"synthetic solve evidence, no compiler or Docker ran\n", 0o400)
            command = ["/usr/bin/docker", "buildx", "build", "--builder", "owned",
                       *driver.producer_arguments(capsule, prepared.path)]
            write(prepared.path / "metadata.json", source.release.canonical(
                {"buildx.build.ref": "owned/owned-node/" + "a" * 24}), 0o400)
            completed = driver.finish(prepared, result | {"command": command, "log": str(log),
                                      "log_sha256": sha(log.read_bytes())}, "owned")
        return completed

    def reopen(self, completed, revision=None, profile="ci", version=fixture.VERSION, pin=None):
        return driver.reopen(completed["receipt"]["path"], pin or completed["receipt"]["sha256"],
                             self.repo, revision or self.revision, profile, version)

    def test_completed_reopen_holds_original_bytes_and_never_builds_or_rewrites(self):
        completed = self.completed_task()
        task = self.base / "task"
        before = {name: (sha((task / name).read_bytes()), (task / name).stat().st_mtime_ns)
                  for name in ("build.json", "metadata.json", "build.log", "assets/producer.json", "assets/cw.d")}
        with mock.patch.object(driver.owner, "run_owned", side_effect=AssertionError("no replay")), \
             mock.patch.object(driver, "finish", side_effect=AssertionError("no new build evidence")), \
             self.reopen(completed) as retained:
            self.assertIs(retained.reused, True)
            summary = retained.summary
            for name, binding in completed.items():
                self.assertEqual(summary[name], binding)
            self.assertEqual(summary["current_source"], summary["source"])
            summary["source"]["revision"] = "0" * 40
            self.assertEqual(retained.summary["source"]["revision"], self.revision)
            self.assertEqual(set(finalizer.FILES), {name.removeprefix("asset/") for name in retained.files
                                                   if name.startswith("asset/")})
            retained.revalidate()
            retained.revalidate()
        self.assertEqual(before, {name: (sha((task / name).read_bytes()), (task / name).stat().st_mtime_ns)
                                  for name in before})

    def test_docs_only_revision_reuse_preserves_original_compilation_identity(self):
        completed = self.completed_task()
        write(self.repo / "README.md", b"docs-only consumer revision\n")
        self.git("add", "README.md")
        self.git("-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.invalid", "commit", "-q", "-m", "docs only")
        current = self.git("rev-parse", "HEAD").strip().decode()
        with self.reopen(completed, revision=current) as retained:
            summary = retained.summary
            self.assertEqual(summary["source"], completed["source"])
            self.assertEqual(summary["payload"]["source_revision"], self.revision)
            self.assertEqual(summary["current_source"]["revision"], current)
            self.assertNotEqual(summary["current_source"]["git_tree"], summary["source"]["git_tree"])
            self.assertEqual(summary["current_source"]["source_tree_sha256"], summary["source"]["source_tree_sha256"])
            self.assertEqual(summary["build_ref"], completed["build_ref"])
            retained.revalidate()

    def test_reopen_wrong_pin_revision_profile_version_and_relevant_input_refuse(self):
        completed = self.completed_task()
        for changes in ({"pin": "0" * 64}, {"revision": "0" * 40}, {"profile": "release"}, {"version": "v9.9.9"}):
            with self.subTest(changes=changes), self.assertRaises(FAILURES):
                self.reopen(completed, **changes)
        for name in ("crates/demo/src/lib.rs", "scripts/ci/images/finalize-cw-runtime-source.py",
                     "images/base/apt-transport.conf"):
            path = self.repo / name
            raw, mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
            write(path, raw + b"\nchanged source or prerequisite\n", mode)
            with self.subTest(name=name), self.assertRaises(FAILURES):
                self.reopen(completed)
            write(path, raw, mode)
        with self.reopen(completed) as retained:
            write(self.repo / "crates/demo/src/extra.rs", b"pub fn added() {}\n")
            with self.assertRaises(FAILURES):
                retained.revalidate()

    def test_reopen_changed_retained_assets_log_metadata_and_foreign_path_refuse(self):
        for index, name in enumerate(("assets/cw", "assets/cw.d", "assets/runtime.pack", "build.log", "metadata.json")):
            completed = self.completed_task("task-" + str(index))
            task = Path(completed["receipt"]["path"]).parent
            path = task / name
            raw, mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
            with self.reopen(completed) as retained:
                write(path, raw + b"changed", mode)
                with self.subTest(name=name), self.assertRaises(FAILURES):
                    retained.revalidate()
            with self.assertRaises(FAILURES):
                self.reopen(completed)
        completed = self.completed_task("foreign-task")
        task = Path(completed["receipt"]["path"]).parent
        receipt_path = task / "build.json"
        original = source.release.parse_canonical(receipt_path.read_bytes())
        foreign = str(self.base / "foreign")
        changed = original | {"metadata": original["metadata"] | {"path": foreign}}
        raw = source.release.canonical(changed)
        write(receipt_path, raw, 0o400)
        original_held, opened = driver.source.HeldSourceFile, []
        def tracked_open(path, *args, **kwargs):
            opened.append(str(path))
            return original_held(path, *args, **kwargs)
        with mock.patch.object(driver.source, "HeldSourceFile", side_effect=tracked_open):
            with self.assertRaises(FAILURES):
                self.reopen(completed, pin=sha(raw))
        self.assertNotIn(foreign, opened)
        self.assertIn(str(task / "metadata.json"), opened)

    def test_prepared_dispatch_requires_fresh_outputs_and_success_route_is_closed(self):
        with driver.prepare_plan(self.repo, self.revision, "ci", fixture.VERSION, self.base / "task") as prepared:
            prepared.before_dispatch()
            write(prepared.path / "build.log", b"stale log\n", 0o400)
            with self.assertRaises(FAILURES):
                prepared.before_dispatch()
        for value in ("0" * 40, True, ""):
            with self.assertRaises(FAILURES):
                driver.prepare_plan(self.repo, value, "dev", fixture.VERSION, self.base / "unallocated")
            self.assertFalse((self.base / "unallocated").exists())

    def test_fixed_plan_no_recipe_command_context_or_target_overrides(self):
        with driver.prepare_plan(self.repo, self.revision, "release", "0.1.0", self.base / "task") as prepared:
            arguments = driver.producer_arguments(prepared.capsule, prepared.path)
            self.assertEqual(arguments[:4], ["--platform", "linux/amd64", "--target", "cw-runtime-export"])
            self.assertIn("CODEWIRE_RUST_PROFILE=release", arguments)
            self.assertIn("cw-source=" + str(prepared.capsule.path), arguments)
            with self.assertRaises(FAILURES):
                driver.producer_arguments(prepared.capsule, prepared.path, "other")
        flags = ["--source-dir", str(self.repo), "--source-sha", self.revision, "--profile", "ci",
                 "--version", fixture.VERSION, "--output", str(self.base / "unused")]
        for extra in (["--profile", "release"], ["--version", ""], ["--source-di", str(self.repo)],
                      ["--build-command", "true"], ["--tag", "unreviewed"]):
            with self.subTest(extra=extra), mock.patch.object(driver, "prepare_plan") as prepare:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    driver.main(flags + extra)
                prepare.assert_not_called()

    def test_real_cargo_alias_normalizes_exact_bytes_without_mutating_original_inode(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            alias = target / "deps/cw-0123456789abcdef"
            alias.parent.mkdir(mode=0o700)
            os.link(binary, alias)
            before = source.asset.stamp(binary.stat())
            self.assertEqual(before["nlink"], 2)
            with self.admits(capsule) as admitted:
                receipt = finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result,
                                             self.base / "cargo-export", target, cargo)
                admitted.revalidate()
            exported = self.base / "cargo-export/cw"
            self.assertEqual(source.asset.stamp(binary.stat()), before)
            self.assertEqual(source.asset.stamp(alias.stat()), before)
            self.assertEqual(exported.read_bytes(), binary.read_bytes())
            self.assertEqual((exported.stat().st_nlink, stat.S_IMODE(exported.stat().st_mode)), (1, 0o500))
            self.assertNotEqual((exported.stat().st_dev, exported.stat().st_ino), (before["dev"], before["ino"]))
            self.assertEqual(receipt["payload"]["sha256"], sha(binary.read_bytes()))
            self.assertEqual(receipt["payload"]["size"], before["size"])
            self.assertEqual(set(os.listdir(self.base / "cargo-export")), finalizer.FILES)
            checked = finalizer.verify_export(self.base / "cargo-export", capsule.model,
                                              capsule.outputs["request.json"].sha256)
            self.assertEqual(checked, receipt)

    def test_compiler_alias_normalization_refuses_unknown_links_metadata_and_directory(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            raw = binary.read_bytes()
            deps = target / "deps"
            deps.mkdir(mode=0o700)
            alias = deps / "cw-0123456789abcdef"
            unknown = deps / "DIAGNOSTIC_SECRET_CANARY"
            external = target / "outside-alias"
            replacement = target / "replacement"
            spare = deps / "unrelated"
            for kind in ("outside", "unknown", "extra", "writable", "symlink", "special", "bound", "deps-symlink"):
                for path in (binary, alias, unknown, external, replacement, spare):
                    if os.path.lexists(path):
                        path.unlink()
                write(binary, raw, 0o500)
                if kind == "outside":
                    os.link(binary, external)
                elif kind == "unknown":
                    os.link(binary, unknown)
                else:
                    os.link(binary, alias)
                if kind == "extra":
                    os.link(binary, external)
                elif kind == "writable":
                    binary.chmod(0o522)
                elif kind == "symlink":
                    binary.unlink()
                    binary.symlink_to(alias)
                elif kind == "special":
                    binary.unlink()
                    os.mkfifo(binary, 0o600)
                elif kind == "bound":
                    write(spare, b"not a candidate", 0o400)
                elif kind == "deps-symlink":
                    moved = target / "moved-deps"
                    deps.rename(moved)
                    deps.symlink_to(moved)
                output = self.base / ("refused-" + kind)
                try:
                    with self.subTest(kind=kind), self.admits(capsule) as admitted, \
                            mock.patch.object(finalizer, "MAX_COMPILER_DEPS", 1 if kind == "bound" else source.MAX_FILES), \
                            self.assertRaises(FAILURES):
                        finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result, output, target, cargo)
                    self.assertFalse(output.exists())
                finally:
                    if kind == "deps-symlink":
                        deps.unlink()
                        moved.rename(deps)

    def test_replaced_cargo_alias_refuses_before_receipt_after_exclusive_copy(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            alias = target / "deps/cw-0123456789abcdef"
            alias.parent.mkdir(mode=0o700)
            os.link(binary, alias)
            replacement = target / "replacement"
            write(replacement, binary.read_bytes(), 0o500)
            output = self.base / "race-export"
            with self.admits(capsule) as admitted:
                original = admitted.selected.runtime_transports
                def replace_after_copy(*args, **kwargs):
                    exported = output / "cw"
                    self.assertEqual((exported.stat().st_nlink, stat.S_IMODE(exported.stat().st_mode)), (1, 0o500))
                    os.replace(replacement, alias)
                    return original(*args, **kwargs)
                with mock.patch.object(admitted.selected, "runtime_transports", side_effect=replace_after_copy), \
                        self.assertRaises(FAILURES):
                    finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result, output, target, cargo)
                self.assertFalse((output / "producer.json").exists())
                self.assertNotEqual((alias.stat().st_dev, alias.stat().st_ino), (binary.stat().st_dev, binary.stat().st_ino))

    def test_cargo_build_dir_alias_normalizes_exact_bytes_without_mutating_original_inode(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            unit_out = target / "build" / finalizer.COMPILER_PACKAGE / "0123456789abcdef" / "out"
            unit_out.mkdir(parents=True, mode=0o700)
            # Sibling unit directories in the same package (without a matching cw)
            # are skipped cleanly without leaking descriptors.
            sibling_out = target / "build" / finalizer.COMPILER_PACKAGE / "fedcba9876543210" / "out"
            sibling_out.mkdir(parents=True, mode=0o700)
            write(sibling_out / "other", b"not cw\n", 0o400)
            alias = unit_out / "cw"
            os.link(binary, alias)
            before = source.asset.stamp(binary.stat())
            self.assertEqual(before["nlink"], 2)
            self.assertFalse((target / "deps").exists())
            with self.admits(capsule) as admitted:
                receipt = finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result,
                                             self.base / "cargo-v2-export", target, cargo)
                admitted.revalidate()
            exported = self.base / "cargo-v2-export/cw"
            self.assertEqual(source.asset.stamp(binary.stat()), before)
            self.assertEqual(source.asset.stamp(alias.stat()), before)
            self.assertEqual(exported.read_bytes(), binary.read_bytes())
            self.assertEqual((exported.stat().st_nlink, stat.S_IMODE(exported.stat().st_mode)), (1, 0o500))
            self.assertNotEqual((exported.stat().st_dev, exported.stat().st_ino), (before["dev"], before["ino"]))
            self.assertEqual(receipt["payload"]["sha256"], sha(binary.read_bytes()))
            self.assertEqual(receipt["payload"]["size"], before["size"])
            self.assertEqual(set(os.listdir(self.base / "cargo-v2-export")), finalizer.FILES)
            checked = finalizer.verify_export(self.base / "cargo-v2-export", capsule.model,
                                              capsule.outputs["request.json"].sha256)
            self.assertEqual(checked, receipt)

    def test_cargo_build_dir_alias_refuses_unknown_links_metadata_and_directories(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            raw = binary.read_bytes()
            cases = ("wrong-package", "uppercase-hash", "non-hex-hash", "wrong-name", "extra", "writable",
                     "binary-symlink", "build-symlink", "package-symlink", "unit-symlink", "out-symlink",
                     "out-writable", "bound")
            for kind in cases:
                if (target / "build").is_symlink():
                    (target / "build").unlink()
                elif (target / "build").exists():
                    shutil.rmtree(target / "build")
                for leftover in (target / "moved-dir", target / "outside-alias", binary):
                    if os.path.lexists(leftover):
                        if leftover.is_dir() and not leftover.is_symlink():
                            shutil.rmtree(leftover)
                        else:
                            leftover.unlink()
                write(binary, raw, 0o500)
                if kind == "wrong-package":
                    alias = target / "build/other-package/0123456789abcdef/out/cw"
                elif kind == "uppercase-hash":
                    alias = target / "build" / finalizer.COMPILER_PACKAGE / "0123456789ABCDEF/out/cw"
                elif kind == "non-hex-hash":
                    alias = target / "build" / finalizer.COMPILER_PACKAGE / "not-a-hex-hash!!/out/cw"
                elif kind == "wrong-name":
                    alias = target / "build" / finalizer.COMPILER_PACKAGE / "0123456789abcdef/out/cw-other"
                else:
                    alias = target / "build" / finalizer.COMPILER_PACKAGE / "0123456789abcdef/out/cw"
                alias.parent.mkdir(parents=True, mode=0o700)
                os.link(binary, alias)
                if kind == "extra":
                    os.link(binary, target / "outside-alias")
                elif kind == "writable":
                    binary.chmod(0o522)
                elif kind == "binary-symlink":
                    binary.unlink()
                    binary.symlink_to(alias)
                elif kind in ("build-symlink", "package-symlink", "unit-symlink", "out-symlink"):
                    victim = {"build-symlink": target / "build",
                              "package-symlink": target / "build" / finalizer.COMPILER_PACKAGE,
                              "unit-symlink": target / "build" / finalizer.COMPILER_PACKAGE / "0123456789abcdef",
                              "out-symlink": alias.parent}[kind]
                    moved = target / "moved-dir"
                    victim.rename(moved)
                    victim.symlink_to(moved)
                elif kind == "out-writable":
                    alias.parent.chmod(0o777)
                elif kind == "bound":
                    spare = target / "build" / finalizer.COMPILER_PACKAGE / "fedcba9876543210/out"
                    spare.mkdir(parents=True, mode=0o700)
                output = self.base / ("refused-v2-" + kind)
                with self.subTest(kind=kind), self.admits(capsule) as admitted, \
                        mock.patch.object(finalizer, "MAX_COMPILER_DEPS", 1 if kind == "bound" else source.MAX_FILES), \
                        self.assertRaises(FAILURES):
                    finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result, output, target, cargo)
                self.assertFalse(output.exists())

    def test_replaced_cargo_build_dir_alias_refuses_before_receipt_after_exclusive_copy(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            alias = target / "build" / finalizer.COMPILER_PACKAGE / "0123456789abcdef/out/cw"
            alias.parent.mkdir(parents=True, mode=0o700)
            os.link(binary, alias)
            replacement = target / "replacement"
            write(replacement, binary.read_bytes(), 0o500)
            output = self.base / "race-v2-export"
            with self.admits(capsule) as admitted:
                original = admitted.selected.runtime_transports
                def replace_after_copy(*args, **kwargs):
                    exported = output / "cw"
                    self.assertEqual((exported.stat().st_nlink, stat.S_IMODE(exported.stat().st_mode)), (1, 0o500))
                    os.replace(replacement, alias)
                    return original(*args, **kwargs)
                with mock.patch.object(admitted.selected, "runtime_transports", side_effect=replace_after_copy), \
                        self.assertRaises(FAILURES):
                    finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result, output, target, cargo)
                self.assertFalse((output / "producer.json").exists())
                self.assertNotEqual((alias.stat().st_dev, alias.stat().st_ino), (binary.stat().st_dev, binary.stat().st_ino))

    def test_real_hardlinked_compiler_output_reports_binary_phase_before_export(self):
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            alias = target / "DIAGNOSTIC_SECRET_CANARY"
            os.link(binary, alias)
            self.assertEqual(binary.stat().st_nlink, 2)
            with self.admits(capsule) as admitted, self.assertRaises(FAILURES) as refused:
                # Real shared record/dep-info admission succeeds; the original
                # single-link held-file guard refuses this compiler output.
                finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result,
                                   self.base / "export", target, cargo)
            value = json.loads(finalizer.failure_diagnostic(refused.exception)
                               [len(finalizer.DIAGNOSTIC_PREFIX):])
            self.assertEqual((value["phase"], value["exception"], value["errno"]),
                             ("export-binary", "value", "none"))
            self.assertNotIn("DIAGNOSTIC_SECRET_CANARY", json.dumps(value))
            self.assertFalse((self.base / "export").exists())

    def test_export_boundary_refusals_render_closed_phase_without_source_chain(self):
        canary = "DIAGNOSTIC_SECRET_CANARY"
        cases = (("export-admission", "admit_build"),
                 ("export-transports", "runtime_transports"),
                 ("export-verify", "verify_export"))
        with self.prepare() as capsule:
            binary, depinfo, target, cargo, result = self.build_bytes(capsule)
            with self.admits(capsule) as admitted:
                for phase, method in cases:
                    error = source.Refused(canary)
                    error.__cause__ = RuntimeError(canary)
                    error.__context__ = RuntimeError(canary)
                    owner = finalizer if method == "verify_export" else admitted.selected
                    output = self.base / phase
                    with self.subTest(phase=phase), \
                            mock.patch.object(owner, method, side_effect=error) as boundary, \
                            contextlib.redirect_stdout(io.StringIO()) as stdout, \
                            self.assertRaises(source.Refused) as refused:
                        finalizer.finalize(admitted, binary, depinfo, fixture.RUSTC, result,
                                           output, target, cargo)
                    self.assertIs(refused.exception, error)
                    boundary.assert_called_once()
                    self.assertEqual(stdout.getvalue(), "")
                    text = finalizer.failure_diagnostic(refused.exception)
                    value = json.loads(text[len(finalizer.DIAGNOSTIC_PREFIX):])
                    self.assertEqual((value["phase"], value["exception"], value["errno"]),
                                     (phase, "value", "none"))
                    self.assertNotIn(canary, text)
                    self.assertLess(len(text.encode("ascii")), 1024)
                    if phase != "export-verify":
                        self.assertFalse((output / "producer.json").exists())
                admitted.revalidate()

    def test_finalizer_fixed_home_uses_created_export_parent_before_compiler(self):
        work = self.base / "compiler-output"
        work.mkdir(mode=0o755)
        work.chmod(0o755)
        expected_home = work / "compiler-home"
        original_admit = finalizer.owner.admit_output
        boundary = RuntimeError("fixed compiler boundary reached")

        def admit_home(path):
            # Old shared-/tmp placement fails here without creating any host path.
            self.assertEqual(path, expected_home)
            original_admit(path)

        with self.prepare() as capsule, \
                mock.patch.object(finalizer, "SOURCE_ROOT", capsule.path / "source"), \
                mock.patch.object(finalizer, "GIT_ROOT", capsule.path / "git"), \
                mock.patch.object(finalizer, "REQUEST", capsule.path / "request.json"), \
                mock.patch.object(finalizer, "WORK", work), \
                mock.patch.object(finalizer.signal, "signal"), \
                mock.patch.object(finalizer.owner, "arm_custody"), \
                mock.patch.object(finalizer, "prepare_descriptor_capacity"), \
                mock.patch.dict(os.environ, {"CODEWIRE_RUST_PROFILE": "ci"}), \
                mock.patch.object(finalizer.os, "fstatvfs", return_value=mock.Mock(f_flag=os.ST_RDONLY)), \
                mock.patch.object(finalizer.owner, "admit_output", side_effect=admit_home) as admitted_home, \
                mock.patch.object(finalizer, "subprocess", mock.Mock(SubprocessError=finalizer.subprocess.SubprocessError, check_output=mock.Mock(side_effect=boundary))) as compiler_process, \
                mock.patch.object(finalizer.owner, "run_owned") as compile_command, \
                mock.patch.object(finalizer, "finalize") as export, \
                self.assertRaises(RuntimeError) as reached:
            # Real source admission and original output/private-directory guards;
            # readonly mount and process custody are existing separate components.
            finalizer.main(["--request-sha256", capsule.outputs["request.json"].sha256])
        self.assertIs(reached.exception, boundary)
        admitted_home.assert_called_once_with(expected_home)
        metadata = expected_home.lstat()
        self.assertTrue(stat.S_ISDIR(metadata.st_mode))
        self.assertEqual(metadata.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o700)
        self.assertEqual(expected_home.resolve(), expected_home)
        self.assertEqual(compiler_process.check_output.call_args.kwargs["env"]["HOME"], str(expected_home))
        self.assertEqual(compiler_process.check_output.call_args.kwargs["env"]["TMPDIR"], str(expected_home))
        self.assertEqual(finalizer._DIAGNOSTIC["phase"], "rustc")
        compile_command.assert_not_called()
        export.assert_not_called()

    def test_finalizer_home_retains_output_refusals_before_compiler(self):
        original_admit = finalizer.owner.admit_output
        original_directory = finalizer.owner.private_directory
        with self.prepare() as capsule:
            for variant in ("writable-parent", "symlink-parent", "existing-home", "missing-parent"):
                with self.subTest(variant=variant):
                    work = self.base / variant
                    if variant == "symlink-parent":
                        target = self.base / "actual-output"
                        target.mkdir(mode=0o700)
                        work.symlink_to(target, target_is_directory=True)
                    elif variant != "missing-parent":
                        work.mkdir(mode=0o700)
                        if variant == "writable-parent":
                            work.chmod(0o777)
                    expected_home = work / "compiler-home"
                    if variant == "existing-home":
                        expected_home.mkdir(mode=0o700)
                    before = finalizer.owner.stamp(work.lstat()) if work.exists() else None

                    def admit_home(path):
                        self.assertEqual(path, expected_home)
                        original_admit(path)

                    with mock.patch.object(finalizer, "SOURCE_ROOT", capsule.path / "source"), \
                            mock.patch.object(finalizer, "GIT_ROOT", capsule.path / "git"), \
                            mock.patch.object(finalizer, "REQUEST", capsule.path / "request.json"), \
                            mock.patch.object(finalizer, "WORK", work), \
                            mock.patch.object(finalizer.signal, "signal"), \
                            mock.patch.object(finalizer.owner, "arm_custody"), \
                            mock.patch.object(finalizer, "prepare_descriptor_capacity"), \
                            mock.patch.dict(os.environ, {"CODEWIRE_RUST_PROFILE": "ci"}), \
                            mock.patch.object(finalizer.os, "fstatvfs", return_value=mock.Mock(f_flag=os.ST_RDONLY)), \
                            mock.patch.object(finalizer.owner, "admit_output", side_effect=admit_home), \
                            mock.patch.object(finalizer.owner, "private_directory", wraps=original_directory) as private, \
                            mock.patch.object(finalizer, "subprocess", mock.Mock(SubprocessError=finalizer.subprocess.SubprocessError, check_output=mock.Mock())) as compiler_process, \
                            mock.patch.object(finalizer.owner, "run_owned") as compile_command, \
                            mock.patch.object(finalizer, "finalize") as export, \
                            self.assertRaises(FAILURES):
                        finalizer.main(["--request-sha256", capsule.outputs["request.json"].sha256])
                    private.assert_not_called()
                    compiler_process.check_output.assert_not_called()
                    compile_command.assert_not_called()
                    export.assert_not_called()
                    self.assertEqual(finalizer._DIAGNOSTIC["phase"], "home")
                    self.assertEqual(finalizer.owner.stamp(work.lstat()) if work.exists() else None, before)
                    if variant != "existing-home":
                        self.assertFalse(os.path.lexists(expected_home))
            capsule.revalidate()

    def test_docker_recipe_one_real_compiler_run_and_closed_pins(self):
        text = (ROOT / "images/cw-runtime/Dockerfile").read_text()
        stage = text.split(" AS cw-builder\n", 1)[1].split("\nFROM ", 1)[0]
        self.assertEqual(sum(line.startswith("RUN ") for line in stage.splitlines()), 1)
        self.assertLess(stage.index("mkdir /out &&"), stage.index("codewire-rust-build python3"))
        self.assertEqual(finalizer.WORK, Path("/out"))
        self.assertIn("codewire-rust-build python3 /src/scripts/ci/images/finalize-cw-runtime-source.py", stage)
        self.assertIn("from=cw-source,source=git,target=/source-git,readonly", stage)
        self.assertIn("from=cw-source,source=source,target=/src,readonly", stage)
        self.assertIn("FROM scratch AS cw-source", text)
        self.assertIn("--version 0.23.0", text)
        self.assertIn("zig-x86_64-linux-0.15.2", text)
        self.assertNotIn("ARG RUST_IMAGE", text)
        self.assertNotIn("COPY .git", text)


def session_states(session):
    """The sorted states of the processes in `session`, read as the
    finalizer reads them."""
    states = []
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        try:
            fields = Path(f"/proc/{entry.name}/stat").read_text().rsplit(") ", 1)[1].split()
        except (OSError, IndexError):
            continue
        if int(fields[3]) == session:
            states.append(fields[0])
    return sorted(states)


class FinalizerDiagnostic(unittest.TestCase):
    def test_compile_deadline_names_itself_and_shows_each_process_state(self):
        # A family like #4847's: one process spinning, one asleep in the kernel.
        script = "import os,time\nif os.fork()==0:\n time.sleep(30)\nelse:\n while True: pass\n"
        family = subprocess.Popen([sys.executable, "-c", script], start_new_session=True)
        self.addCleanup(family.wait)
        self.addCleanup(os.killpg, family.pid, 9)
        # Until the fork has happened and both have settled: on a loaded host
        # a fixed half second saw one process, still starting (state D).
        deadline = time.monotonic() + 10
        while session_states(family.pid) != ["R", "S"]:
            self.assertLess(time.monotonic(), deadline, session_states(family.pid))
            time.sleep(0.05)
        with mock.patch.dict(finalizer._DIAGNOSTIC, {"phase": "compile"}), \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            finalizer.compile_deadline(family.pid)
            phase = finalizer._DIAGNOSTIC["phase"]
            text = finalizer.failure_diagnostic(ValueError("kernel command failed"))
        self.assertEqual(phase, "compile-deadline")
        self.assertEqual(json.loads(text[len(finalizer.DIAGNOSTIC_PREFIX):])["phase"], "compile-deadline")
        lines = stderr.getvalue().splitlines()
        self.assertIn(f"passed its {finalizer.COMPILER_DEADLINE} s deadline", lines[0])
        states = sorted(line.split(" state=")[1][0] for line in lines[1:])
        self.assertEqual(states, ["R", "S"])
        for line in lines[1:]:
            self.assertRegex(line, r"comm=python[^ ]* state=[RS] cpu_s=\d+ threads=1 rss_mib=\d+ "
                                   r"wchan=[A-Za-z0-9_?-]+ read_bytes=\d+ write_bytes=\d+$")

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "Linux custody required")
    def test_a_failing_deadline_snapshot_still_stops_the_compile_and_names_the_phase(self):
        owner = finalizer.owner
        owner.arm_custody()
        owner.STOP = None
        root = Path(tempfile.mkdtemp(prefix="compile-deadline-"))
        self.addCleanup(shutil.rmtree, root)

        def failing_snapshot(session):
            with mock.patch.object(finalizer.os, "sysconf", side_effect=ValueError("no sysconf")):
                finalizer.compile_deadline(session)

        with mock.patch.dict(finalizer._DIAGNOSTIC, {"phase": "compile"}), \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaisesRegex(ValueError, '"timed_out": true') as refused:
                owner.run_owned([sys.executable, "-c", "import time; time.sleep(30)"], root,
                                {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, root / "compile.log",
                                time.monotonic() + 0.2, grace=0.1, cleanup_bound=60,
                                on_deadline=failing_snapshot)
            text = finalizer.failure_diagnostic(refused.exception)
        self.assertIn("run_owned: deadline snapshot failed: ValueError", stderr.getvalue())
        self.assertEqual(json.loads(text[len(finalizer.DIAGNOSTIC_PREFIX):])["phase"], "compile-deadline")
        self.assertEqual(owner.children(), set())

    def test_closed_refusal_diagnostic_never_renders_secret_exception_fields(self):
        canary = "DIAGNOSTIC_SECRET_CANARY"
        cases = (
            (OSError(24, canary, "/" + canary), "os", "process_fd_limit"),
            (OSError(30, canary, "/" + canary), "os", "readonly"),
            (OSError(987654, canary, "/" + canary), "os", "other"),
            (finalizer.release.ReleaseError(canary), "release", "none"),
            (ValueError(canary), "value", "none"),
            (KeyError(canary), "key", "none"),
            (TypeError(canary), "type", "none"),
            (subprocess.CalledProcessError(53, [canary], output=canary, stderr=canary), "subprocess-exit", "none"),
            (subprocess.TimeoutExpired([canary], 1, output=canary, stderr=canary), "subprocess-timeout", "none"),
            (subprocess.SubprocessError(canary), "subprocess", "none"),
        )
        for error, category, code in cases:
            error.__cause__ = RuntimeError(canary)
            error.__context__ = RuntimeError(canary)
            with self.subTest(category=category, code=code), \
                    mock.patch.dict(finalizer._DIAGNOSTIC, {"phase": canary,
                                    "source_held_files_at_admit": True, "source_held_fds_at_admit": canary}), \
                    mock.patch.object(finalizer.resource, "getrlimit", return_value=(2048, finalizer.resource.RLIM_INFINITY)):
                text = finalizer.failure_diagnostic(error)
            self.assertNotIn(canary, text)
            self.assertLess(len(text.encode("ascii")), 1024)
            self.assertTrue(text.startswith(finalizer.DIAGNOSTIC_PREFIX))
            value = json.loads(text[len(finalizer.DIAGNOSTIC_PREFIX):])
            self.assertEqual(value, {"schema": "codewire.cw.runtime-source-refusal/v1", "phase": "unknown",
                                    "exception": category, "errno": code,
                                    "returncode": 53 if category == "subprocess-exit" else None,
                                    "nofile": {"soft": 2048, "hard": "unlimited"},
                                    "source_held_files_at_admit": None, "source_held_fds_at_admit": None})
        with mock.patch.dict(finalizer._DIAGNOSTIC, {"phase": "readonly", "source_held_files_at_admit": 12,
                                                    "source_held_fds_at_admit": 84}), \
                mock.patch.object(finalizer.resource, "getrlimit", side_effect=OSError(24, canary)):
            value = json.loads(finalizer.failure_diagnostic(ValueError(canary))[len(finalizer.DIAGNOSTIC_PREFIX):])
        self.assertEqual(value["phase"], "readonly")
        self.assertEqual((value["source_held_files_at_admit"], value["source_held_fds_at_admit"]), (12, 84))
        self.assertIsNone(value["nofile"])
        self.assertNotIn(canary, json.dumps(value))

    def test_capsule_refusal_reports_fixed_phase_before_compiler_or_export(self):
        error = OSError(24, "DIAGNOSTIC_SECRET_CANARY", "/DIAGNOSTIC_SECRET_CANARY")
        with mock.patch.object(finalizer.signal, "signal"), \
                mock.patch.object(finalizer.owner, "arm_custody"), \
                mock.patch.object(finalizer, "prepare_descriptor_capacity") as capacity, \
                mock.patch.object(finalizer.source, "admit", side_effect=error), \
                mock.patch.object(finalizer.owner, "admit_output") as output, \
                mock.patch.object(finalizer.subprocess, "check_output") as rustc, \
                mock.patch.object(finalizer.owner, "run_owned") as compile_command, \
                mock.patch.object(finalizer, "finalize") as export, \
                contextlib.redirect_stdout(io.StringIO()) as stdout, \
                self.assertRaises(OSError) as refused:
            finalizer.main(["--request-sha256", "a" * 64])
        self.assertIs(refused.exception, error)
        capacity.assert_called_once_with("a" * 64)
        self.assertEqual(stdout.getvalue(), "")
        for effect in (output, rustc, compile_command, export):
            effect.assert_not_called()
        value = json.loads(finalizer.failure_diagnostic(error)[len(finalizer.DIAGNOSTIC_PREFIX):])
        self.assertEqual((value["phase"], value["exception"], value["errno"]), ("capsule", "os", "process_fd_limit"))
        self.assertIsNone(value["source_held_files_at_admit"])
        self.assertIsNone(value["source_held_fds_at_admit"])
        self.assertNotIn("DIAGNOSTIC_SECRET_CANARY", json.dumps(value))


class CompileRefusal(unittest.TestCase):
    """A compile refusal says why Cargo failed, without a credential (#5421)."""

    KEY_ID = "AKIDCOMPILECANARY01"
    SECRET = "compile-secret-canary-value-0123456789"
    TOKEN = "env-token-canary-value-0123"

    def write(self, name, text):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / name
        path.write_text(text, encoding="utf-8")
        return path

    def refusal(self, log_text, environ=None, phase="compile", exit_code=101):
        log = self.write("compile.log", log_text)
        if environ is None:
            credentials = self.write("credentials", f"[default]\naws_access_key_id = {self.KEY_ID}\n"
                                                    f"aws_secret_access_key = {self.SECRET}\n")
            environ = {"AWS_SHARED_CREDENTIALS_FILE": str(credentials), "CI_RUNNER_TOKEN": self.TOKEN}
        error = ValueError("kernel command failed")
        error.owned_result = {"exit": exit_code, "timed_out": False}
        with mock.patch.dict(finalizer._DIAGNOSTIC, {"phase": phase}):
            return finalizer.compile_refusal(error, log, environ)

    def test_a_compile_failure_names_cargo_s_exit_and_its_error_lines(self):
        lines = self.refusal("   Compiling cw v0.1.0\n"
                             "error[E0425]: cannot find value `x` in this scope\n"
                             "  --> crates/cw/src/main.rs:3:5\n"
                             "   |\n"
                             "error: could not compile `cw` (bin \"cw\") due to 1 previous error\n")
        self.assertEqual(lines[0], "finalize-cw-runtime-source: compile_exit=101 timed_out=false")
        self.assertEqual(lines[1:], ["compile| error[E0425]: cannot find value `x` in this scope",
                                     "compile|   --> crates/cw/src/main.rs:3:5",
                                     "compile| error: could not compile `cw` (bin \"cw\") due to 1 previous error"])

    def test_a_failed_build_script_shows_its_stderr_bounded(self):
        stderr = "".join(f"line {n}\n" for n in range(20))
        lines = self.refusal("error: failed to run custom build command for `codewire-proto`\n"
                             "--- stderr\n" + stderr + "\nwarning: build failed\n")
        self.assertIn("compile| --- stderr", lines)
        self.assertEqual([line for line in lines if line.startswith("compile| line ")],
                         [f"compile| line {n}" for n in range(finalizer.COMPILE_STDERR_LINES)])

    def test_no_credential_is_printed_even_on_a_marked_line(self):
        lines = self.refusal(f"error: {self.SECRET}\n"
                             f"error: key id {self.KEY_ID}\n"
                             "--- stderr\n"
                             f"thread 'main' panicked at build.rs:1: {self.TOKEN}\n")
        text = "\n".join(lines)
        for canary in (self.SECRET, self.KEY_ID, self.TOKEN):
            self.assertNotIn(canary, text)
        self.assertIn("compile| error: [redacted]", lines)
        self.assertIn("compile| error: key id [redacted]", lines)

    def test_an_unreadable_key_file_shows_no_log_line(self):
        lines = self.refusal(f"error: {self.SECRET}\n",
                             environ={"AWS_SHARED_CREDENTIALS_FILE": "/nonexistent/credentials"})
        self.assertEqual(len(lines), 2)
        self.assertIn("no compile log line is shown", lines[1])
        self.assertNotIn(self.SECRET, "\n".join(lines))

    def test_a_line_can_neither_run_a_workflow_command_nor_carry_control_bytes(self):
        lines = self.refusal("error: ::stop-commands::x\n"
                             "--- stderr\n"
                             "::add-mask::nothing\n"
                             "\x1b[31merror\x1b[0m: colour\n")
        for line in lines[1:]:
            self.assertTrue(line.startswith(finalizer.COMPILE_LINE_PREFIX), line)
            self.assertTrue(all(" " <= character <= "~" for character in line), line)
        self.assertIn("compile| ?[31merror?[0m: colour", lines)

    def test_lines_are_bounded_in_number_and_length(self):
        lines = self.refusal("".join(f"error: {'x' * 1000}\n" for _ in range(200)))
        self.assertEqual(len(lines), 1 + finalizer.COMPILE_LINES)
        self.assertTrue(all(len(line) <= len(finalizer.COMPILE_LINE_PREFIX) + finalizer.COMPILE_LINE_CHARS
                            for line in lines))

    def test_any_other_phase_prints_only_the_fixed_diagnostic(self):
        self.assertEqual(self.refusal("error: anything\n", phase="export"), [])

    def test_run_owned_keeps_its_result_on_the_refusal(self):
        log = Path(self.enterContext(tempfile.TemporaryDirectory())) / "owned.log"
        with self.assertRaises(ValueError) as refused:
            finalizer.owner.run_owned([sys.executable, "-c", "raise SystemExit(7)"], ".", dict(os.environ),
                                      log, time.monotonic() + 30)
        self.assertEqual(refused.exception.owned_result["exit"], 7)


if __name__ == "__main__":
    if "--legacy-head-witness" in sys.argv:
        LEGACY_HEAD_WITNESS = True
        sys.argv.remove("--legacy-head-witness")
    ROOT.joinpath(".tmp").mkdir(exist_ok=True)
    unittest.main()
