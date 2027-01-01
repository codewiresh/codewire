#!/usr/bin/env python3
"""Synthetic proof for the local VM runtime's parts cache and source pins (#2539).

Nothing here downloads, builds or publishes: the public origin is the release
tests' in-process FakeR2, and source downloads are served from memory.
"""

import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cw_release_fixtures as fx  # noqa: E402

release = fx.release
ROOT = fx.ROOT
sys.path.insert(0, str(ROOT / "scripts/ci/release"))
import cw_release_r2 as r2  # noqa: E402
import local_runtime_parts as parts  # noqa: E402
import local_runtime_sources as sources  # noqa: E402

HOST = {"macos": "26.0", "sdk": "26.0", "clang": "Apple clang version 17.0.0"}


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts/dev" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RecipeTest(unittest.TestCase):
    def setUp(self):
        self.root = fx.scratch("runtime-parts.")
        self.addCleanup(shutil.rmtree, self.root)
        for shape in parts.PARTS.values():
            for relative in shape["files"]:
                (self.root / relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / relative, self.root / relative)
            for tree in shape.get("trees", ()):
                shutil.copytree(ROOT / tree, self.root / tree)
        self.pins = self.root / "scripts/ci/release/local-runtime-sources.json"
        self.pins.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(parts.PINS, self.pins)

    def recipe(self, name, host=None):
        return parts.recipe(name, self.root, host=host)

    def test_a_recipe_is_its_exact_inputs(self):
        kernel = self.recipe("kernel-arm64")
        self.assertEqual(kernel, parts.recipe("kernel-arm64", host=None))
        self.assertTrue(release.is_hex(kernel, 64))
        x86_64 = self.recipe("kernel-x86_64")
        config = self.root / "scripts/ci/verify/linux-vmm-kernel/arm64.config"
        config.write_bytes(config.read_bytes() + b"# changed\n")
        self.assertNotEqual(self.recipe("kernel-arm64"), kernel)
        self.assertEqual(self.recipe("kernel-x86_64"), x86_64)
        config = self.root / "scripts/ci/verify/linux-vmm-kernel/x86_64.config"
        config.write_bytes(config.read_bytes() + b"# changed\n")
        self.assertNotEqual(self.recipe("kernel-x86_64"), x86_64)

    def test_a_kernel_recipe_names_its_architecture(self):
        # The x86_64 kernel is its own part: its recipe takes the x86_64
        # configuration and the architecture build-runtime-kernel.sh is given.
        shape = parts.PARTS["kernel-x86_64"]
        self.assertEqual(shape["arch"], "x86_64")
        self.assertIn("scripts/ci/verify/linux-vmm-kernel/x86_64.config", shape["files"])
        self.assertNotIn("scripts/ci/verify/linux-vmm-kernel/arm64.config", shape["files"])
        self.assertEqual(parts.PARTS["kernel-arm64"]["arch"], "arm64")
        before = self.recipe("kernel-x86_64")
        with unittest.mock.patch.dict(parts.PARTS, {"kernel-x86_64": {**shape, "arch": "arm64"}}):
            self.assertNotEqual(self.recipe("kernel-x86_64"), before)
        # The Mac-native parts have no architecture, so their recipes keep
        # the inputs they had before the Linux kernel joined the cache.
        for name in ("e2fsprogs-macos", "git-macos"):
            self.assertNotIn("arch", parts.PARTS[name])
        self.assertEqual(parts.SIDE_PARTS, {"linux": ("kernel-arm64", "kernel-x86_64", "cloud-hypervisor-x86_64", "igvm-stage0-x86_64"),
                                            "macos": ("e2fsprogs-macos", "git-macos", "vz-runner-macos")})
        script = (ROOT / "scripts/ci/release/build-local-runtime.sh").read_text()
        for side, names in parts.SIDE_PARTS.items():
            self.assertIn(" ".join(names), script, side)

    def test_a_recipe_ignores_other_parts_inputs(self):
        before = {name: self.recipe(name, HOST if shape["host"] else None) for name, shape in parts.PARTS.items()}
        pins = json.loads(self.pins.read_bytes())
        pins["sources"]["git"]["sha256"] = "0" * 64
        self.pins.write_text(json.dumps(pins))
        after = {name: self.recipe(name, HOST if shape["host"] else None) for name, shape in parts.PARTS.items()}
        self.assertNotEqual(after["git-macos"], before["git-macos"])
        self.assertEqual(after["kernel-arm64"], before["kernel-arm64"])
        self.assertEqual(after["kernel-x86_64"], before["kernel-x86_64"])
        self.assertEqual(after["e2fsprogs-macos"], before["e2fsprogs-macos"])

    def test_the_signed_helper_is_keyed_by_its_sources_and_signing_identity(self):
        # #1905: the helper is signed once per recipe, so its recipe is what
        # the executable is built from and how it is signed, and nothing else.
        package = self.root / "crates/codewire-local-vmm/macos-vz-runner"
        before = self.recipe("vz-runner-macos", HOST)
        others = {name: self.recipe(name, HOST if shape["host"] else None)
                  for name, shape in parts.PARTS.items() if name != "vz-runner-macos"}
        for relative in ("Tests/CodewireVZRunnerTests/New.swift", "README.md", ".build/release/codewire-vz-runner"):
            (package / relative).parent.mkdir(parents=True, exist_ok=True)
            (package / relative).write_text("not an input of the executable\n")
        self.assertEqual(self.recipe("vz-runner-macos", HOST), before)
        changed = {}
        for relative in ("Sources/CodewireVZRunner/main.swift", "Package.swift", "developer-entitlements.plist"):
            original = (package / relative).read_bytes()
            (package / relative).write_bytes(original + b"\n")
            changed[relative] = self.recipe("vz-runner-macos", HOST)
            (package / relative).write_bytes(original)
        (package / "Sources/CodewireVZRunner/New.swift").write_text("// new\n")
        changed["a new source"] = self.recipe("vz-runner-macos", HOST)
        (package / "Sources/CodewireVZRunner/New.swift").unlink()
        shape = parts.PARTS["vz-runner-macos"]
        with unittest.mock.patch.dict(parts.PARTS, {"vz-runner-macos": {
                **shape, "signing": {**shape["signing"], "identifier": "codewire-vz-runner"}}}):
            changed["another identifier"] = self.recipe("vz-runner-macos", HOST)
        changed["another SDK"] = self.recipe("vz-runner-macos", {**HOST, "sdk": "26.1"})
        for reason, recipe in changed.items():
            with self.subTest(reason=reason):
                self.assertNotEqual(recipe, before)
        self.assertEqual(len(set(changed.values())), len(changed))
        self.assertEqual(self.recipe("vz-runner-macos", HOST), before)
        self.assertEqual({name: self.recipe(name, HOST if shape["host"] else None)
                          for name, shape in parts.PARTS.items() if name != "vz-runner-macos"}, others)
        (package / "Sources/CodewireVZRunner/link.swift").symlink_to("main.swift")
        with self.assertRaisesRegex(parts.PartsError, "not a regular file"):
            self.recipe("vz-runner-macos", HOST)

    def test_the_helper_signing_identity_is_one_identity(self):
        signing = parts.PARTS["vz-runner-macos"]["signing"]
        self.assertEqual(signing, {"identifier": "sh.codewire.vz-runner", "team": "PXQZM3GLP5"})
        pack = load_tool("macos-local-runtime")
        self.assertEqual((pack.HELPER_IDENTIFIER, pack.HELPER_TEAM), (signing["identifier"], signing["team"]))
        self.assertIn(f"readonly identifier='{signing['identifier']}'",
                      (ROOT / "scripts/ci/release/sign-macos-helper.sh").read_text())
        self.assertIn(f"readonly macos_team_id='{signing['team']}'",
                      (ROOT / "scripts/ci/release/macos-signing.sh").read_text())
        self.assertEqual(parts.PARTS["vz-runner-macos"]["outputs"], (pack.PRODUCT,))

    def test_mac_native_parts_are_keyed_by_their_host(self):
        with self.assertRaises(parts.PartsError):
            self.recipe("git-macos")
        with self.assertRaises(parts.PartsError):
            self.recipe("kernel-arm64", HOST)
        with self.assertRaises(parts.PartsError):
            self.recipe("git-macos", {**HOST, "xcode": "x"})
        self.assertNotEqual(self.recipe("git-macos", HOST), self.recipe("git-macos", {**HOST, "sdk": "26.1"}))


class CacheTest(unittest.TestCase):
    def setUp(self):
        self.base = fx.scratch("runtime-cache.")
        self.addCleanup(shutil.rmtree, self.base)
        self.fake = fx.FakeR2()
        self.origin = r2.PublicOrigin(self.fake)
        self.built = self.base / "built"
        self.built.mkdir()
        for name in parts.PARTS["git-macos"]["outputs"]:
            (self.built / name).write_bytes(f"synthetic {name}\n".encode())
        self.recipe = "a" * 64

    def publish(self, record=None):
        record = record or parts.record("git-macos", self.recipe, self.built)
        self.fake.store(parts.record_key(self.recipe), record)
        for name in parts.PARTS["git-macos"]["outputs"]:
            data = (self.built / name).read_bytes()
            self.fake.store(release.blob_key(fx.digest(data)), data)
        return record

    def test_a_hit_writes_exactly_the_recorded_bytes(self):
        record = self.publish()
        self.assertEqual(release.parse_canonical(record)["part"], "git-macos")
        out = self.base / "out"
        self.assertTrue(parts.fetch(self.origin, "git-macos", self.recipe, out))
        for name in parts.PARTS["git-macos"]["outputs"]:
            self.assertEqual((out / name).read_bytes(), (self.built / name).read_bytes())
            self.assertEqual((out / name).stat().st_mode & 0o777, 0o755)

    def test_only_a_part_s_executables_are_executable(self):
        recipe = "e" * 64
        built = self.base / "kernel"
        built.mkdir()
        (built / "vmlinuz-6.18.48-codewire8").write_bytes(b"synthetic bzImage\n")
        self.fake.store(parts.record_key(recipe), parts.record("kernel-x86_64", recipe, built))
        data = (built / "vmlinuz-6.18.48-codewire8").read_bytes()
        self.fake.store(release.blob_key(fx.digest(data)), data)
        out = self.base / "out"
        self.assertTrue(parts.fetch(self.origin, "kernel-x86_64", recipe, out))
        self.assertEqual(sorted(path.name for path in out.iterdir()), ["vmlinuz-6.18.48-codewire8"])
        self.assertEqual((out / "vmlinuz-6.18.48-codewire8").stat().st_mode & 0o777, 0o644)
        for name, shape in parts.PARTS.items():
            with self.subTest(part=name):
                self.assertLessEqual(set(shape["executables"]), set(shape["outputs"]))

    def test_a_miss_writes_nothing(self):
        out = self.base / "out"
        self.assertFalse(parts.fetch(self.origin, "git-macos", self.recipe, out))
        self.assertFalse(out.exists())

    def test_cached_bytes_must_match_their_record(self):
        self.publish()
        git = (self.built / "git").read_bytes()
        self.fake.store(release.blob_key(fx.digest(git)), git + b"tampered")
        with self.assertRaisesRegex(parts.PartsError, "differs from its record"):
            parts.fetch(self.origin, "git-macos", self.recipe, self.base / "out")
        self.assertFalse((self.base / "out").exists())

    def test_presence_reads_only_the_record(self):
        self.assertFalse(parts.present(self.origin, "git-macos", self.recipe))
        record = self.publish()
        self.assertTrue(parts.present(self.origin, "git-macos", self.recipe))
        self.assertEqual([request for request in self.fake.requests if "/blobs/" in request[2]], [])
        self.fake.store(parts.record_key(self.recipe), record.replace(b"git-macos", b"e2fsprogs-macos"))
        with self.assertRaises(parts.PartsError):
            parts.present(self.origin, "git-macos", self.recipe)

    def test_a_record_names_one_part_and_recipe(self):
        record = parts.record("git-macos", self.recipe, self.built)
        for name, recipe in (("e2fsprogs-macos", self.recipe), ("git-macos", "b" * 64)):
            with self.subTest(part=name, recipe=recipe), self.assertRaises(parts.PartsError):
                parts.parse_record(record, name, recipe)
        value = json.loads(record)
        value["files"]["extra"] = value["files"]["git"]
        with self.assertRaises(parts.PartsError):
            parts.parse_record(release.canonical(value), "git-macos", self.recipe)

    def test_a_record_may_carry_the_provenance_of_its_run(self):
        provenance = {"source_sha": "f" * 40, "version": "v0.3.390", "run_id": "14001",
                      "build_runner": "mac-runner-20261015-101500", "sign_runner": "trusted-runner-3",
                      "notary_submission_id": "0b7e5f2a-1c3d-4e5f-8a9b-0c1d2e3f4a5b"}
        record = parts.record("git-macos", self.recipe, self.built, provenance)
        self.assertEqual(json.loads(record)["provenance"], provenance)
        self.assertEqual(parts.parse_record(record, "git-macos", self.recipe),
                         json.loads(parts.record("git-macos", self.recipe, self.built))["files"])
        for bad in ({}, {"builder": "x"}, {"source_sha": "f" * 39}, {"version": "v1 2"}, {"run_id": 14001},
                    {"version": "x" * 201}):
            with self.subTest(provenance=bad), self.assertRaises(parts.PartsError):
                parts.record("git-macos", self.recipe, self.built, bad)
        value = json.loads(record)
        value["provenance"]["sign_runner"] = "a runner; rm -rf"
        with self.assertRaises(parts.PartsError):
            parts.parse_record(release.canonical(value), "git-macos", self.recipe)

    def test_provenance_is_assembled_field_by_field(self):
        path = self.base / "provenance.json"
        tool = [sys.executable, str(ROOT / "scripts/ci/release/local_runtime_parts.py"), "provenance",
                "--file", str(path)]
        subprocess.run([*tool, "--set", "source_sha=" + "a" * 40, "--set", "version=v0.3.390"], check=True)
        subprocess.run([*tool, "--set", "run_id=7"], check=True)
        self.assertEqual(release.parse_canonical(path.read_bytes()),
                         {"source_sha": "a" * 40, "version": "v0.3.390", "run_id": "7"})
        for args in (("--set", "run_id=8"), ("--set", "colour=blue"), ("--set", "version")):
            with self.subTest(args=args):
                result = subprocess.run([*tool, *args], capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn("runtime-part: REJECT", result.stderr)
        record = subprocess.run([sys.executable, str(ROOT / "scripts/ci/release/local_runtime_parts.py"), "record",
                                 "--part", "git-macos", "--recipe", self.recipe, "--dir", str(self.built),
                                 "--provenance", str(path)], capture_output=True, check=True).stdout
        self.assertEqual(json.loads(record)["provenance"]["run_id"], "7")


class PublishTest(unittest.TestCase):
    """Records are written by the publishing job only, after the blobs."""

    @classmethod
    def setUpClass(cls):
        cls.base = fx.scratch("runtime-records.")
        cls.signer = fx.Signer(cls.base)
        (cls.base / "signed").mkdir()
        cls.dist = fx.signed_delivery(cls.base / "signed", cls.signer, runtime=True)[0]

    @classmethod
    def tearDownClass(cls):
        cls.signer.close()
        shutil.rmtree(cls.base)

    def setUp(self):
        self.fake = fx.FakeR2()
        self.s3 = r2.S3(self.fake, r2.Credentials(fx.ACCESS_KEY, fx.SECRET_KEY))
        self.records = fx.scratch("runtime-records-dir.")
        self.addCleanup(shutil.rmtree, self.records)
        # The git part's two files, as the runtime document pins them.
        _, document, blobs = release.local_runtime_paths(self.dist)
        document = json.loads(document.read_bytes())
        git = document["targets"]["macos-aarch64"]["lock"]["git"]
        self.built = fx.scratch("runtime-built.")
        self.addCleanup(shutil.rmtree, self.built)
        for key, name in (("git", "git"), ("git_remote_https", "git-remote-https")):
            shutil.copyfile(blobs / git[key]["sha256"], self.built / name)
        self.recipe = "c" * 64

    def write(self, recipe=None, directory=None):
        recipe = recipe or self.recipe
        data = parts.record("git-macos", recipe, directory or self.built)
        (self.records / f"{recipe}.json").write_bytes(data)
        return data

    def test_records_are_written_once_and_read_back(self):
        data = self.write()
        self.assertEqual(parts.publish(self.s3, self.dist, self.records), 1)
        self.assertEqual(self.fake.objects[parts.record_key(self.recipe)][0], data)
        self.assertTrue(all(request[3].get("if-none-match") == "*" for request in self.fake.puts()))
        self.assertEqual(parts.publish(self.s3, self.dist, self.records), 1)

    def test_a_record_names_only_published_blobs(self):
        (self.built / "git").write_bytes(b"not a published blob\n")
        self.write()
        with self.assertRaisesRegex(parts.PartsError, "does not publish"):
            parts.publish(self.s3, self.dist, self.records)
        self.assertEqual(self.fake.puts(), [])

    def test_an_existing_record_with_other_bytes_is_kept(self):
        value = json.loads(self.write())
        value["files"]["git"] = value["files"]["git-remote-https"]
        existing = release.canonical(value)
        self.fake.store(parts.record_key(self.recipe), existing)
        self.assertEqual(parts.publish(self.s3, self.dist, self.records), 0)
        self.assertEqual(self.fake.objects[parts.record_key(self.recipe)][0], existing)

    def test_a_record_is_named_by_its_recipe(self):
        self.write()
        (self.records / f"{self.recipe}.json").rename(self.records / f"{'d' * 64}.json")
        with self.assertRaisesRegex(parts.PartsError, "named by its recipe"):
            parts.publish(self.s3, self.dist, self.records)
        self.assertEqual(self.fake.puts(), [])


class RuntimeModeTest(unittest.TestCase):
    """The dry run builds the runtime exactly when one of its inputs changes."""

    def test_a_runtime_input_selects_the_full_build(self):
        for paths, mode in (
            ([], "parts"),
            (["docs/dev/README.md", "crates/codewire-cli/src/main.rs"], "parts"),
            (["crates/codewire-local-vmm/src/lib.rs"], "parts"),
            (["crates/codewire-local-vmm/macos-vz-runner/Sources/Runner/main.swift"], "full"),
            (["crates/codewire-vmm-guest-probe/src/main.rs"], "full"),
            (["Cargo.lock"], "full"),
            (["scripts/ci/release/local-runtime-sources.json"], "full"),
            (["scripts/ci/verify/linux-vmm-kernel/arm64.config"], "full"),
            (["scripts/ci/select/select-verification.sh"], "full"),
            (["scripts/ci/release"], "parts"),
            (["Cargo.lock.orig"], "parts"),
        ):
            with self.subTest(paths=paths):
                self.assertEqual(parts.runtime_mode(paths), mode)

    def test_runtime_inputs_cover_every_part_and_trigger_the_dry_run(self):
        for name, shape in parts.PARTS.items():
            for path in (*shape["files"], *(tree + "Main.swift" for tree in shape.get("trees", ()))):
                with self.subTest(part=name, path=path):
                    self.assertEqual(parts.runtime_mode([path]), "full")
        workflow = (ROOT / ".gitea/workflows/cw-release-dry-run.yaml").read_text()
        triggers = workflow.split("    paths:\n", 1)[1].split("\n  workflow_dispatch:", 1)[0]
        patterns = [line.strip()[3:-1] for line in triggers.splitlines()]
        for entry in parts.RUNTIME_INPUTS:
            with self.subTest(entry=entry):
                self.assertTrue((ROOT / entry).exists())
                self.assertTrue(any(entry == pattern or (pattern.endswith("/**") and entry.startswith(pattern[:-2]))
                                    for pattern in patterns), f"{entry} does not trigger the dry run")

    def test_the_mode_reads_changed_paths_on_stdin(self):
        result = subprocess.run([sys.executable, str(ROOT / "scripts/ci/release/local_runtime_parts.py"),
                                 "runtime-mode"], input="README.md\nCargo.lock\n", capture_output=True,
                                text=True, check=True)
        self.assertEqual(result.stdout, "full\n")


class BuildScriptTest(unittest.TestCase):
    """The orchestrator refuses a bad invocation before it writes anything."""

    def run_script(self, *args):
        return subprocess.run(["bash", str(ROOT / "scripts/ci/release/build-local-runtime.sh"), *args],
                              capture_output=True, text=True, check=False)

    def test_bad_invocations_write_nothing(self):
        base = fx.scratch("runtime-build-script.")
        self.addCleanup(shutil.rmtree, base)
        output = base / "out"
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        release_args = ("--source-sha", head, "--version", "v1.2.3")
        self.assertEqual(self.run_script().returncode, 2)
        for args, message in (
            (("windows", "--output", str(output)), "mode must be linux, helper or macos"),
            (("helper", "--output", str(output)), "the helper is built on an Apple silicon Mac"),
            (("linux", "--helper", str(base), *release_args, "--output", str(output)),
             "--helper is for the macos side"),
            (("macos", "--linux", str(base), "--source-sha", "a" * 40, "--output", str(output)),
             "Apple silicon Mac"),
            (("linux", *release_args, "--output", "relative"), "absolute path"),
            (("linux", *release_args, "--output", str(base)), "already exists"),
            (("linux", "--bogus"), "unknown argument"),
            (("linux", "--check", "--output", str(output)), "--check takes no other argument"),
            (("linux", "--check", "--version", "v1.2.3"), "--check takes no other argument"),
            # Every cw and the document name the release commit and version.
            (("linux", "--version", "v1.2.3", "--output", str(output)), "--source-sha must be the release commit"),
            (("linux", "--source-sha", head, "--output", str(output)), "--version must be the release version"),
            (("linux", "--source-sha", head, "--version", "1.2.3", "--output", str(output)),
             "--version must be the release version"),
            (("linux", "--source-sha", "f" * 40, "--version", "v1.2.3", "--output", str(output)),
             "--source-sha is not this checkout's HEAD"),
            (("linux", "--linux", str(base), *release_args, "--output", str(output)), "--linux is for the macos side"),
        ):
            result = self.run_script(*args)
            self.assertEqual(result.returncode, 1, args)
            self.assertIn(message, result.stderr)
        rel_missing = subprocess.run(
            ["bash", str(ROOT / "scripts/ci/release/build-local-runtime.sh"), "linux", *release_args,
             "--output", str(output)],
            capture_output=True, text=True, check=False,
            env={**os.environ, "LOCAL_RUNTIME_MISSING_PARTS_FILE": "relative.txt"}, timeout=60,
        )
        self.assertEqual(rel_missing.returncode, 1)
        self.assertIn("LOCAL_RUNTIME_MISSING_PARTS_FILE must be an absolute path", rel_missing.stderr)
        self.assertFalse(output.exists())

    def test_a_dispatch_may_build_only_the_arm64_kernel(self):
        # #5253: a dispatched dry run builds the one slow part the Mac's walk
        # needs. Any other part, or both build rules at once, is refused before
        # anything is written.
        base = fx.scratch("runtime-build-only.")
        self.addCleanup(shutil.rmtree, base)
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        args = ["bash", str(ROOT / "scripts/ci/release/build-local-runtime.sh"), "linux",
                "--source-sha", head, "--version", "v1.2.3", "--output", str(base / "out")]
        for extra, message in (
            ({"LOCAL_RUNTIME_BUILD_ONLY": "kernel-x86_64"}, "LOCAL_RUNTIME_BUILD_ONLY may name only kernel-arm64"),
            ({"LOCAL_RUNTIME_BUILD_ONLY": "kernel-arm64 kernel-x86_64"},
             "LOCAL_RUNTIME_BUILD_ONLY may name only kernel-arm64"),
            ({"LOCAL_RUNTIME_BUILD_ONLY": "kernel-arm64", "LOCAL_RUNTIME_NO_BUILD": "1"},
             "set LOCAL_RUNTIME_NO_BUILD or LOCAL_RUNTIME_BUILD_ONLY, not both"),
        ):
            result = subprocess.run(args, capture_output=True, text=True, check=False,
                                    env={**os.environ, **extra}, timeout=60)
            self.assertEqual(result.returncode, 1, extra)
            self.assertIn(message, result.stderr)
            self.assertEqual(list(base.iterdir()), [])
        # The rule a miss follows: the arm64 kernel builds, a missing x86_64
        # kernel leaves the Linux target out, and anything else stops.
        script = (ROOT / "scripts/ci/release/build-local-runtime.sh").read_text()
        cached = script.split("\ncached() {\n", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('[ "$part" != "$LOCAL_RUNTIME_BUILD_ONLY" ] || return 1', cached)
        self.assertIn('kernel-x86_64|cloud-hypervisor-x86_64|igvm-stage0-x86_64) return 2 ;;', cached)
        self.assertIn("this run builds only $LOCAL_RUNTIME_BUILD_ONLY\" >&2\n         exit 4", cached)
        linux = script.split("\nlinux() {\n", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('  [ "$linux_target" = true ] || return 0\n', linux)
        self.assertIn("    side_by_side aarch64-guest-root aarch64-cw-runtime\n", linux)

    def test_the_linux_side_may_build_only_the_x86_64_target(self):
        # #5602: the standard pod-runtime image packs only linux-x86_64, so its
        # job leaves out the aarch64 parts. A bad value, or the rule beside
        # LOCAL_RUNTIME_BUILD_ONLY, is refused before anything is written.
        base = fx.scratch("runtime-x86-only.")
        self.addCleanup(shutil.rmtree, base)
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        args = ["bash", str(ROOT / "scripts/ci/release/build-local-runtime.sh"), "linux",
                "--source-sha", head, "--version", "v1.2.3", "--output", str(base / "out")]
        for extra, message in (
            ({"LOCAL_RUNTIME_LINUX_X86_64_ONLY": "yes"}, "LOCAL_RUNTIME_LINUX_X86_64_ONLY may be only 1"),
            ({"LOCAL_RUNTIME_LINUX_X86_64_ONLY": "1", "LOCAL_RUNTIME_BUILD_ONLY": "kernel-arm64"},
             "set LOCAL_RUNTIME_BUILD_ONLY or LOCAL_RUNTIME_LINUX_X86_64_ONLY, not both"),
        ):
            result = subprocess.run(args, capture_output=True, text=True, check=False,
                                    env={**os.environ, **extra}, timeout=60)
            self.assertEqual(result.returncode, 1, extra)
            self.assertIn(message, result.stderr)
            self.assertEqual(list(base.iterdir()), [])
        # With the rule, the linux side builds the x86_64 chain alone, and
        # refuses rather than packing nothing when its kernel is missing.
        script = (ROOT / "scripts/ci/release/build-local-runtime.sh").read_text()
        linux = script.split("\nlinux() {\n", 1)[1].split("\n}\n", 1)[0]
        only = linux.split('if [ -n "${LOCAL_RUNTIME_LINUX_X86_64_ONLY:-}" ]; then\n', 1)[1].split("  elif", 1)[0]
        self.assertIn('[ "$linux_target" = true ] || die', only)
        self.assertIn("    side_by_side x86_64-cw-runtime x86_64-guest-root\n", only)
        self.assertNotIn("aarch64", only)

    def test_a_noexec_output_parent_is_refused_before_anything_is_written(self):
        # #4324: the parts' builds run tools from the scratch beside DIR.
        noexec = next((Path(path) for path in ("/dev/shm", "/tmp")
                       if Path(path).is_dir() and os.access(path, os.W_OK)
                       and os.statvfs(path).f_flag & os.ST_NOEXEC), None)
        if noexec is None:
            self.skipTest("no writable noexec mount on this host")
        base = Path(tempfile.mkdtemp(prefix="runtime-build-noexec.", dir=noexec))
        self.addCleanup(shutil.rmtree, base)
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        # A script that let it through stops at its first lookup, not in a build.
        closed = "http://127.0.0.1:9"
        environment = {**os.environ, "LOCAL_RUNTIME_NO_BUILD": "1", "FETCH_PINNED_ATTEMPTS": "1",
                       **{name: closed for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
                                                    "ALL_PROXY")}}
        result = subprocess.run(["bash", str(ROOT / "scripts/ci/release/build-local-runtime.sh"), "linux",
                                 "--source-sha", head, "--version", "v1.2.3", "--output", str(base / "out")],
                                capture_output=True, text=True, check=False, env=environment, timeout=120)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"{base} does not allow executing files (noexec mount)", result.stderr)
        self.assertEqual(list(base.iterdir()), [])

    def test_the_macos_side_packs_only_a_signed_helper(self):
        # #1905: the release's macOS side never builds or signs the helper. It
        # packs one signed in this run or cached, and the pack holds it to the
        # Developer ID requirement (macos-local-runtime.py --helper). Only a
        # dry run with LOCAL_RUNTIME_NO_BUILD=1 may pass --dry-run-unsigned-helper
        # (no cache record written).
        script = (ROOT / "scripts/ci/release/build-local-runtime.sh").read_text()
        macos = script.split("\nmacos() {\n", 1)[1].split("\n}\n", 1)[0]
        signed = script.split("\nsigned_helper() {\n", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('    signed_helper "$output/vz-runner-macos"\n', macos)
        self.assertIn('    helper_args=(--helper "$output/vz-runner-macos/codewire-vz-runner")\n', macos)
        self.assertIn('    helper_args=(--unsigned-helper "$dry_run_unsigned_helper")\n', macos)
        self.assertIn('[ "${LOCAL_RUNTIME_NO_BUILD:-}" = 1 ] ||\n'
                      '             die "--dry-run-unsigned-helper is only allowed with LOCAL_RUNTIME_NO_BUILD=1 (dry run)"',
                      script)
        self.assertNotIn("codesign", script)
        self.assertNotIn("swift", macos + signed)
        self.assertIn('die "the signed VZ helper (recipe $recipe) is not cached', signed)
        # Outside macos mode, --dry-run-unsigned-helper is refused.
        base = fx.scratch("runtime-dry-run-helper.")
        self.addCleanup(shutil.rmtree, base)
        dummy = base / "codewire-vz-runner"
        dummy.write_bytes(b"dummy")
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/ci/release/build-local-runtime.sh"), "linux",
             "--source-sha", head, "--version", "v1.2.3",
             "--dry-run-unsigned-helper", str(dummy), "--output", str(base / "out")],
            capture_output=True, text=True, check=False, timeout=60)
        self.assertEqual(result.returncode, 1)
        self.assertIn("--dry-run-unsigned-helper is for the macos side", result.stderr)


class GuestRootBuilderTest(unittest.TestCase):
    """The guest root builds in its pinned container, never on the runner's toolchain."""

    RUNNER_SCRIPTS = ("build-local-runtime.sh", "build-runtime-kernel.sh", "build-runtime-guest-root.sh",
                      "build-runtime-cw.sh", "build-runtime-cloud-hypervisor.sh", "build-runtime-igvm.sh",
                      "runtime-container.sh")

    def test_the_runner_toolchain_is_never_changed(self):
        # The CI runner's Rust toolchain is sealed; a rustup change fails only
        # in CI (main dry run 12507). Nothing on the release's Linux side may
        # depend on one.
        for name in self.RUNNER_SCRIPTS:
            code = [line for line in (ROOT / "scripts/ci/release" / name).read_text().splitlines()
                    if not line.lstrip().startswith("#")]
            with self.subTest(script=name):
                self.assertFalse([line for line in code if re.search(r"\brustup\b", line)])

    def test_the_builder_is_the_sealed_release(self):
        pins = sources.load_pins()["guest_root_builder"]
        script = (ROOT / "scripts/ci/verify/build-local-vmm-initramfs.sh").read_text()
        rust = re.search(r"^readonly REQUIRED_RUST='([0-9.]+)'$", script, re.M).group(1)
        protoc = re.search(r"^readonly REQUIRED_PROTOC='libprotoc ([0-9.]+)'$", script, re.M).group(1)
        sealed = (ROOT / "scripts/ci/setup/assert-ci-runner-image.sh").read_text()
        self.assertIn(f"readonly rust_version='{rust}'", sealed)
        self.assertRegex(pins["image"], r"^docker\.io/library/rust@sha256:[0-9a-f]{64}$")
        self.assertIn(f"rust:{rust}-", pins["origin"])
        # The arm64 guest and the x86_64 archive packer the recipe also builds.
        self.assertEqual(sorted(pins["rust_std"]), ["aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"])
        for target, tarball in pins["rust_std"].items():
            self.assertRegex(tarball["url"], rf"^https://static\.rust-lang\.org/dist/[0-9-]+/rust-std-{rust}-{target}\.tar\.xz$")
            self.assertRegex(tarball["sha256"], r"^[0-9a-f]{64}$")
        self.assertIn(f"/download/v{protoc}/protoc-{protoc}-linux-x86_64.zip", pins["protoc"]["url"])
        # The same protoc zip the release workflows install on the runner.
        workflow = (ROOT / ".gitea/workflows/cli-release.yaml").read_text()
        self.assertIn(pins["protoc"]["url"], workflow)
        self.assertIn(f'{pins["protoc"]["sha256"]} /tmp/protoc.zip', workflow)

    def run_with_fake_docker(self, job_mounts, *paths):
        fake = fx.scratch("runtime-docker.")
        self.addCleanup(shutil.rmtree, fake)
        (fake / "docker").write_text("#!/bin/sh\n[ \"$1\" = inspect ] || exit 9\nprintf '%b' \"$FAKE_MOUNTS\"\n")
        (fake / "docker").chmod(0o755)
        shell = ('. "$1"; shift; runtime_container_mounts "$@" || exit $?; '
                 'printf "%s\\n" "${RUNTIME_MOUNTS[@]}"')
        return subprocess.run(["bash", "-c", shell, "bash", str(ROOT / "scripts/ci/release/runtime-container.sh"),
                               *paths], capture_output=True, text=True, check=False,
                              env={"PATH": f"{fake}:/usr/bin:/bin", "FAKE_MOUNTS": job_mounts})

    def test_a_job_container_shares_only_the_mounts_that_hold_the_paths(self):
        mounts = ("volume\tjob-workspace\t/workspace\n"
                  "bind\t/var/run/docker.sock\t/var/run/docker.sock\n"
                  "volume\tjob-env\t/var/run/act\n"
                  "bind\t/srv/tools\t/workspace/tools\n")
        result = self.run_with_fake_docker(mounts, "job1", "/workspace/repo", "/workspace/tools/protoc.zip",
                                           "--", "/workspace/out")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(result.stdout.split()), sorted([
            "--mount", "type=volume,source=job-workspace,target=/workspace",
            "--mount", "type=bind,source=/srv/tools,target=/workspace/tools"]))
        refused = self.run_with_fake_docker(mounts, "job1", "/workspace/repo", "--", "/tmp/out")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("/tmp/out is not on a mount of job1", refused.stderr)
        self.assertNotEqual(self.run_with_fake_docker(mounts, "job 1", "/workspace/repo").returncode, 0)

    def test_without_a_job_container_paths_are_bound_read_only_unless_writable(self):
        result = self.run_with_fake_docker("", "", "/src", "/in/a", "--", "/out")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), [
            "--mount", "type=bind,source=/src,target=/src,readonly",
            "--mount", "type=bind,source=/in/a,target=/in/a,readonly",
            "--mount", "type=bind,source=/out,target=/out"])

    def test_the_rust_std_check_keeps_the_guest_root_s_own_target(self):
        # The loop over every pinned rust-std target once reused `target`, so
        # an aarch64 guest root's BusyBox and runc were checked against the
        # x86_64 pins after it and the macOS target's root never built (#2733).
        script = ROOT / "scripts/ci/release/build-runtime-guest-root.sh"
        text = script.read_text()
        self.assertNotRegex(text, r"\bfor target in\b")
        self.assertRegex(text, r'busybox_sha256="\$\(pin initramfs_inputs "\$target" busybox member_sha256\)"')
        for name in ("build-runtime-cw.sh", "build-runtime-kernel.sh"):
            with self.subTest(script=name):
                self.assertNotRegex((ROOT / "scripts/ci/release" / name).read_text(), r"\bfor target in\b")

    def test_bad_invocations_are_refused_before_docker(self):
        base = fx.scratch("runtime-guest-root.")
        self.addCleanup(shutil.rmtree, base)
        files = {name: base / name for name in ("busybox", "runc", "rust-std", "rust-std-2", "protoc.zip")}
        for path in files.values():
            path.write_bytes(b"not the pinned bytes\n")
        script = str(ROOT / "scripts/ci/release/build-runtime-guest-root.sh")
        args = ["--busybox", str(files["busybox"]), "--runc", str(files["runc"]),
                "--rust-std", str(files["rust-std"]), "--rust-std", str(files["rust-std-2"]),
                "--protoc-zip", str(files["protoc.zip"])]
        for extra, message in (
            (["--output", str(base / "initramfs.cpio")], "--target must be"),
            (["--target", "riscv64gc-unknown-linux-musl", "--output", str(base / "initramfs.cpio")],
             "--target must be"),
        ):
            result = subprocess.run(["bash", script, *args, *extra], capture_output=True, text=True,
                                    check=False, env={"PATH": "/usr/bin:/bin"})
            with self.subTest(extra=extra):
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
        args += ["--target", "x86_64-unknown-linux-musl"]
        # The x86_64 recipe runs runc for its version; the read-only input
        # reaches it as an executable copy of the checked bytes.
        text = Path(script).read_text()
        self.assertIn('install -m 0500 "$runc" "$scratch/runc"', text)
        self.assertIn('-e RUNC="$scratch/runc"', text)
        for extra, message in (
            (["--output", "relative.cpio"], "--output must be an absolute path"),
            (["--output", str(base / "missing/initramfs.cpio")], "output parent does not exist"),
            (["--output", str(files["runc"])], "output already exists"),
            (["--cargo-cache", "relative-cache", "--output", str(base / "initramfs.cpio")],
             "--cargo-cache must be an absolute path"),
            (["--cargo-cache", str(files["runc"]), "--output", str(base / "initramfs.cpio")],
             "--cargo-cache is not a regular directory"),
            (["--output", str(base / "initramfs.cpio")], "no --rust-std is the pinned aarch64-unknown-linux-musl tarball"),
        ):
            result = subprocess.run(["bash", script, *args, *extra], capture_output=True, text=True,
                                    check=False, env={"PATH": "/usr/bin:/bin"})
            with self.subTest(extra=extra):
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
        self.assertEqual(sorted(path.name for path in base.iterdir()), sorted(files))


class CwRuntimeBuilderTest(unittest.TestCase):
    """The cw runtimes build in the pinned container with the release's own cross tools."""

    def test_the_cross_tools_are_the_release_delivery_s(self):
        builder = sources.load_pins()["cw_runtime_builder"]
        # Release delivery's Linux builds read these very pins (#3119), on
        # the trusted builder and in the job alike; no workflow repeats them.
        client = (ROOT / "scripts/ci/release/build-cw-linux.sh").read_text()
        self.assertIn('pins = json.load(open(sys.argv[1]))["cw_runtime_builder"]', client)
        self.assertIn('print(pins["zig"]["version"], pins["zig"]["sha256"], pins["cargo_zigbuild"])', client)
        self.assertIn('"$ROOT/scripts/ci/release/local-runtime-sources.json"', client)
        for name in ("cli-release.yaml", "cw-release-dry-run.yaml"):
            workflow = (ROOT / ".gitea/workflows" / name).read_text()
            with self.subTest(workflow=name):
                self.assertNotIn("ZIG_VERSION", workflow)
                self.assertNotIn("CARGO_ZIGBUILD_VERSION", workflow)
        self.assertEqual(builder["zig"]["url"], f"https://ziglang.org/download/{builder['zig']['version']}/"
                                                f"zig-x86_64-linux-{builder['zig']['version']}.tar.xz")
        script = (ROOT / "scripts/ci/release/build-runtime-cw.sh").read_text()
        # Exactly the pinned cargo-zigbuild, from its own lockfile, and the
        # producer that never passes CODEWIRE_LOCAL_RUNTIME to the build.
        self.assertIn('cargo-zigbuild --version \\"\\$ZIGBUILD\\"', script)
        self.assertIn("cargo install --locked ", script)
        self.assertIn('install -m 0755 "$ZIGBUILD_TOOLS/bin/cargo-zigbuild" "$work_root/tools/bin/cargo-zigbuild"', script)
        self.assertIn('actual_zigbuild=\\"\\$(\\"\\$WORK_ROOT/tools/bin/cargo-zigbuild\\" --version)\\"', script)
        self.assertNotIn('tools_path="$ZIGBUILD_TOOLS/bin"', script)
        self.assertIn("scripts/dev/build-native-managed-agent.py", script)
        self.assertIn("work_root=/tmp/cw-runtime-work", script)
        self.assertIn('--target-dir \\"\\$WORK_ROOT/target\\" --cargo-cache \\"\\$WORK_ROOT/cargo-home\\"', script)
        self.assertIn('export SCCACHE_DIR=\\"\\$WORK_ROOT/sccache\\"', script)
        self.assertIn('export SCCACHE_DIR=\\"\\$SCCACHE_LOCAL_DIR\\"', script)
        self.assertIn("unset SCCACHE_BUCKET SCCACHE_ENDPOINT SCCACHE_REGION SCCACHE_S3_USE_SSL", script)
        self.assertIn("export SCCACHE_CONF=/tmp/codewire-sccache.conf", script)
        self.assertIn("/usr/local/bin/sccache --zero-stats", script)
        self.assertIn("/usr/local/bin/sccache --stop-server", script)
        self.assertNotIn('--target-dir \\"\\$SCRATCH/target\\"', script)
        self.assertNotIn('--cargo-cache \\"\\$SCRATCH/cargo-home\\"', script)
        self.assertIn("check-cw-runtime", script)
        self.assertNotIn("CODEWIRE_LOCAL_RUNTIME=", script)
        orchestrator = (ROOT / "scripts/ci/release/build-local-runtime.sh").read_text()
        self.assertIn("prepare_rust_cache\n", orchestrator)
        self.assertIn('--cargo-cache "$work/rust-cache/cargo-home"', orchestrator)
        self.assertIn('--zigbuild-tools "$work/rust-cache/tools"', orchestrator)
        self.assertIn('--sccache-dir "$target_sccache_dir"', orchestrator)
        dry_run = (ROOT / ".gitea/workflows/cw-release-dry-run.yaml").read_text()
        self.assertIn("CODEWIRE_SCCACHE_MODE=local", dry_run)
        self.assertIn('CODEWIRE_SCCACHE_LOCAL_DIR="$local_sccache_dir"', dry_run)
        self.assertNotIn("codewire-sccache-r2-protected.aws", dry_run)
        producer = (ROOT / "scripts/dev/build-native-managed-agent.py").read_text()
        self.assertNotIn("os.environ.copy()", producer)
        self.assertIn('"PATH": path,', producer)
        self.assertIn('"--profile", "runtime"', producer)
        self.assertNotIn('"--profile", "ci"', producer)

    def test_bad_invocations_are_refused_before_docker(self):
        base = fx.scratch("runtime-cw.")
        self.addCleanup(shutil.rmtree, base)
        files = {name: base / name for name in ("rust-std", "rust-std-2", "protoc.zip", "zig.tar.xz")}
        for path in files.values():
            path.write_bytes(b"not the pinned bytes\n")
        script = str(ROOT / "scripts/ci/release/build-runtime-cw.sh")
        inputs = ["--rust-std", str(files["rust-std"]), "--rust-std", str(files["rust-std-2"]),
                  "--protoc-zip", str(files["protoc.zip"]), "--zig", str(files["zig.tar.xz"])]
        good = ["--target", "x86_64-unknown-linux-musl", "--version", "v1.2.3", *inputs]
        inside = ROOT / "scripts"
        for args, message in (
            (["--version", "v1.2.3", *inputs, "--output", str(base / "cw")], "--target must be"),
            (["--target", "aarch64-unknown-linux-gnu", "--version", "v1.2.3", *inputs, "--output", str(base / "cw")],
             "--target must be"),
            (["--target", "x86_64-unknown-linux-musl", "--version", "1.2.3", *inputs, "--output", str(base / "cw")],
             "--version must be vMAJOR.MINOR.PATCH"),
            ([*good, "--output", "relative"], "--output must be an absolute path"),
            ([*good, "--output", str(files["zig.tar.xz"])], "output already exists"),
            ([*good, "--output", str(base / "missing/cw")], "output parent does not exist"),
            ([*good, "--output", str(inside / "cw-runtime-test-output")], "inside the checkout and not git-ignored"),
            ([*good, "--jobs", "17", "--output", str(base / "cw")], "--jobs must be 1 to 16"),
            ([*good, "--cargo-cache", "relative-cache", "--output", str(base / "cw")],
             "--cargo-cache must be an absolute path"),
            ([*good, "--cargo-cache", str(files["zig.tar.xz"]), "--output", str(base / "cw")],
             "--cargo-cache is not a regular directory"),
            ([*good, "--zigbuild-tools", "relative-tools", "--output", str(base / "cw")],
             "--zigbuild-tools must be an absolute path"),
            ([*good, "--zigbuild-tools", str(base), "--output", str(base / "cw")],
             "--zigbuild-tools does not contain bin/cargo-zigbuild"),
            ([*good, "--output", str(base / "cw")], "no --rust-std is the pinned aarch64-unknown-linux-musl tarball"),
        ):
            result = subprocess.run(["bash", script, *args], capture_output=True, text=True, check=False,
                                    env={"PATH": "/usr/bin:/bin"})
            with self.subTest(args=args[-1]):
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
        self.assertEqual(sorted(path.name for path in base.iterdir()), sorted(files))
        self.assertFalse((inside / "cw-runtime-test-output").exists())

    def test_the_ci_work_directory_is_never_cw_source(self):
        # The dry run builds inside its checkout, under .local-runtime/; the
        # cw build's Cargo sources and target directory there must not enter
        # the source digest its build record binds.
        ignored = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", ".local-runtime/tmp/x.rs"],
                                 check=False)
        self.assertEqual(ignored.returncode, 0)
        workflow = (ROOT / ".gitea/workflows/cw-release-dry-run.yaml").read_text()
        self.assertIn('work="$GITHUB_WORKSPACE/.local-runtime"', workflow)


class ScratchDiskBoundTest(unittest.TestCase):
    """Compact Cargo cache seeding, target/ reclamation, orphan sweep, and disk diagnostics (#7308)."""

    def _populate_cargo_cache(self, cache_dir, *, include_git=True, symlink_index=False):
        files = {
            "registry/cache/index.crates.io-abc/serde-1.0.0.crate": b"compact-crate-bytes\n",
            "registry/index/index.crates.io-abc/.cache/se/rd/serde": b"compact-index-bytes\n",
            "registry/src/index.crates.io-abc/serde-1.0.0/src/lib.rs": b"unpacked-registry-src\n",
            "config.toml": b"[net]\noffline = true\n",
            "credentials.toml": b"[registry]\ntoken = 'never-copy'\n",
        }
        if include_git:
            files["git/db/regorus-1234/HEAD"] = b"ref: refs/heads/main\n"
            files["git/checkouts/regorus-1234/8986431/Cargo.toml"] = b"unpacked-git-checkout\n"
        for rel, data in files.items():
            if symlink_index and rel.startswith("registry/index/"):
                continue
            path = cache_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        if symlink_index:
            outside = cache_dir.parent / "outside-index"
            outside.mkdir(parents=True, exist_ok=True)
            (outside / "escape").write_bytes(b"escape\n")
            (cache_dir / "registry/index").symlink_to(outside, target_is_directory=True)

    def _make_synthetic_repo(self, base):
        repo = base / "repo"
        for rel in (
            "scripts/ci/release/build-runtime-guest-root.sh",
            "scripts/ci/release/build-runtime-cw.sh",
            "scripts/ci/release/runtime-container.sh",
            "scripts/dev/cpu-slice.sh",
        ):
            dst = repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)

        inputs = base / "inputs"
        inputs.mkdir()
        blobs = {
            "rust_std_aarch64": b"synthetic-rust-std-aarch64\n",
            "rust_std_x86_64": b"synthetic-rust-std-x86_64\n",
            "protoc": b"synthetic-protoc-zip\n",
            "zig": b"synthetic-zig-tar\n",
            "busybox": b"synthetic-busybox\n",
            "runc": b"synthetic-runc\n",
        }
        paths = {}
        digests = {}
        for name, data in blobs.items():
            p = inputs / name
            p.write_bytes(data)
            paths[name] = p
            digests[name] = hashlib.sha256(data).hexdigest()

        pins = {
            "guest_root_builder": {
                "image": "docker.io/library/rust@sha256:" + "0" * 64,
                "rust_std": {
                    "aarch64-unknown-linux-musl": {
                        "url": "https://example.invalid/rust-std-1.100.0-aarch64-unknown-linux-musl.tar.xz",
                        "sha256": digests["rust_std_aarch64"],
                    },
                    "x86_64-unknown-linux-musl": {
                        "url": "https://example.invalid/rust-std-1.100.0-x86_64-unknown-linux-musl.tar.xz",
                        "sha256": digests["rust_std_x86_64"],
                    },
                },
                "protoc": {
                    "url": "https://example.invalid/protoc.zip",
                    "sha256": digests["protoc"],
                },
            },
            "cw_runtime_builder": {
                "zig": {
                    "version": "0.14.0",
                    "url": "https://example.invalid/zig.tar.xz",
                    "sha256": digests["zig"],
                },
                "cargo_zigbuild": "0.20.0",
            },
            "initramfs_inputs": {
                "x86_64-unknown-linux-musl": {
                    "busybox": {"member_sha256": digests["busybox"]},
                    "runc": {"sha256": digests["runc"]},
                },
            },
        }
        (repo / "scripts/ci/release/local-runtime-sources.json").write_text(json.dumps(pins))
        return repo, paths

    def _write_fake_docker(self, bin_dir, report_path, mode):
        docker = bin_dir / "docker"
        docker.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "env_map = {}\n"
            "mounts = []\n"
            "i = 0\n"
            "while i < len(args):\n"
            "    if args[i] == '-e' and i + 1 < len(args):\n"
            "        if '=' in args[i + 1]:\n"
            "            k, v = args[i + 1].split('=', 1)\n"
            "            env_map[k] = v\n"
            "        i += 2\n"
            "    elif args[i] == '--mount' and i + 1 < len(args):\n"
            "        mounts.append(args[i + 1])\n"
            "        i += 2\n"
            "    else:\n"
            "        i += 1\n"
            "scratch = Path(env_map['SCRATCH'])\n"
            "cargo_home = scratch / 'cargo-home'\n"
            "seeded = {}\n"
            "seeded_inodes = {}\n"
            "if cargo_home.exists():\n"
            "    for p in sorted(cargo_home.rglob('*')):\n"
            "        if p.is_file() or p.is_symlink():\n"
            "            rel = p.relative_to(cargo_home).as_posix()\n"
            "            seeded[rel] = p.read_text(errors='replace')\n"
            "            st = p.lstat()\n"
            "            seeded_inodes[rel] = [st.st_dev, st.st_ino]\n"
            f"Path({str(report_path)!r}).write_text(json.dumps({{'seeded': seeded, 'seeded_inodes': seeded_inodes, 'mounts': mounts, 'env': env_map}}))\n"
            f"if {mode!r} == 'guest-root':\n"
            "    Path(env_map['OUTPUT']).write_bytes(b'synthetic-initramfs\\n')\n"
            f"elif {mode!r} == 'cw':\n"
            "    target_bin = scratch / 'target' / env_map['TARGET'] / 'runtime' / 'cw'\n"
            "    target_bin.parent.mkdir(parents=True, exist_ok=True)\n"
            "    target_bin.write_bytes(b'synthetic-target-artifact\\n')\n"
            "    build_dir = scratch / 'build'\n"
            "    build_dir.mkdir(parents=True, exist_ok=True)\n"
            "    zig_cache = build_dir / 'home' / '.cache' / 'zig' / 'obj'\n"
            "    zig_cache.parent.mkdir(parents=True, exist_ok=True)\n"
            "    zig_cache.write_bytes(b'synthetic-zig-cache\\n')\n"
            "    (build_dir / 'cw').write_bytes(b'admitted-cw\\n')\n"
            "    (build_dir / 'managed-agent-cw.json').write_text(json.dumps({'path': str(build_dir / 'cw')}))\n"
        )
        docker.chmod(0o755)

    def _seed_orphans_and_live(self, out_parent):
        host = socket.gethostname()
        orphan_nopid = out_parent / ".guest-root.orphan1"
        orphan_nopid.mkdir()
        (orphan_nopid / "stale").write_text("stale\n")
        orphan_dead = out_parent / ".cw-runtime.orphan2"
        orphan_dead.mkdir()
        (orphan_dead / ".pid").write_text(f"{host}:99999999\n")
        orphan_foreign = out_parent / ".guest-root.foreign"
        orphan_foreign.mkdir()
        (orphan_foreign / ".pid").write_text("other-container-host:1\n")
        live = out_parent / ".guest-root.live"
        live.mkdir()
        (live / ".pid").write_text(f"{host}:{os.getpid()}\n")
        return orphan_nopid, orphan_dead, orphan_foreign, live

    def test_guest_root_seeds_only_compact_cargo_cache_and_bounds_scratch(self):
        base = fx.scratch("runtime-guest-cache.")
        self.addCleanup(shutil.rmtree, base)
        repo, paths = self._make_synthetic_repo(base)
        cache = base / "cargo-cache"
        self._populate_cargo_cache(cache)
        out_parent = base / "out"
        out_parent.mkdir()
        orphans_and_live = self._seed_orphans_and_live(out_parent)
        bin_dir = base / "bin"
        bin_dir.mkdir()
        report = base / "docker-report.json"
        self._write_fake_docker(bin_dir, report, "guest-root")

        output = out_parent / "initramfs.cpio"
        result = subprocess.run(
            [
                "bash", str(repo / "scripts/ci/release/build-runtime-guest-root.sh"),
                "--target", "x86_64-unknown-linux-musl",
                "--busybox", str(paths["busybox"]),
                "--runc", str(paths["runc"]),
                "--rust-std", str(paths["rust_std_aarch64"]),
                "--rust-std", str(paths["rust_std_x86_64"]),
                "--protoc-zip", str(paths["protoc"]),
                "--cargo-cache", str(cache),
                "--output", str(output),
            ],
            capture_output=True, text=True, check=False,
            env={"PATH": f"{bin_dir}:/usr/bin:/bin", "CI": "true"},
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue(output.is_file())
        data = json.loads(report.read_text())
        self.assertEqual(
            data["seeded"],
            {
                "registry/cache/index.crates.io-abc/serde-1.0.0.crate": "compact-crate-bytes\n",
                "registry/index/index.crates.io-abc/.cache/se/rd/serde": "compact-index-bytes\n",
                "git/db/regorus-1234/HEAD": "ref: refs/heads/main\n",
            },
        )
        # On the same filesystem, compact cache files are hardlinked (zero duplicated blocks)
        # and cleaning the container scratch leaves the shared source cache intact.
        for rel, expected_bytes in data["seeded"].items():
            src_path = cache / rel
            src_st = src_path.lstat()
            self.assertEqual(data["seeded_inodes"][rel], [src_st.st_dev, src_st.st_ino], rel)
            self.assertEqual(src_path.read_text(), expected_bytes, rel)
        self.assertFalse(any(str(cache) in m for m in data["mounts"]), data["mounts"])
        for orphan in orphans_and_live[:3]:
            self.assertFalse(orphan.exists(), f"orphan was not swept: {orphan}")
        self.assertTrue(orphans_and_live[3].exists(), "live sibling scratch dir was swept")
        self.assertEqual(sorted(p.name for p in out_parent.iterdir()), [".guest-root.live", "initramfs.cpio"])
        for expected in ("(start): df -h", "(start): df -i", "(end): df -h", "(end): df -i"):
            self.assertIn(expected, result.stdout)
        guest_script = (ROOT / "scripts/ci/release/build-runtime-guest-root.sh").read_text()
        self.assertIn("rm -rf /tmp/rust-std-extract/*", guest_script)
        self.assertIn('mkdir -p "$SCRATCH/cargo-home" "$SCRATCH/home" "$SCRATCH/tmp"', guest_script)
        self.assertIn('TMPDIR="$SCRATCH/tmp"', guest_script)
        self.assertIn('build-local-vmm-initramfs.sh" --verify-root --serial --target "$TARGET"', guest_script)
        self.assertIn('rm -rf "${scratch:?}/cargo-home" "${scratch:?}/home" "${scratch:?}/tmp"', guest_script)
        guest_cleanup = guest_script.split("\ncleanup() {\n", 1)[1].split("\n}\n", 1)[0]
        self.assertLess(guest_cleanup.index('rm -rf "$scratch"'), guest_cleanup.index("log_disk_usage end"))

    def test_cw_runtime_seeds_only_compact_cargo_cache_and_cleans_target_before_packing(self):
        base = fx.scratch("runtime-cw-cache.")
        self.addCleanup(shutil.rmtree, base)
        repo, paths = self._make_synthetic_repo(base)
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

        pack_check = base / "pack-check.json"
        (repo / "scripts/dev/cw-runtime-image.py").write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'build':\n"
            "    artifact = Path(sys.argv[sys.argv.index('--artifact') + 1])\n"
            "    out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
            "    scratch = artifact.parent.parent\n"
            f"    Path({str(pack_check)!r}).write_text(json.dumps({{\n"
            "        'target_exists': (scratch / 'target').exists(),\n"
            "        'cargo_home_exists': (scratch / 'cargo-home').exists(),\n"
            "        'tools_exists': (scratch / 'tools').exists(),\n"
            "        'home_exists': (scratch / 'home').exists(),\n"
            "        'build_home_exists': (scratch / 'build' / 'home').exists(),\n"
            "        'artifact_exists': artifact.is_file(),\n"
            "    }))\n"
            "    out.mkdir(parents=True, exist_ok=True)\n"
            "    (out / 'image.json').write_text(json.dumps({'index_sha256': 'a' * 64}))\n"
            "    (out / 'cw.oci.tar').write_bytes(b'oci\\n')\n"
            "elif cmd == 'pack':\n"
            "    out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
            "    out.mkdir(parents=True, exist_ok=True)\n"
            "    (out / 'cw-runtime.lock.json').write_text('{}')\n"
            "    (out / 'runtime.pack').write_bytes(b'pack\\n')\n"
        )
        (repo / "scripts/dev/linux-local-runtime.py").write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")

        cache = base / "cargo-cache"
        self._populate_cargo_cache(cache)
        out_parent = base / "out"
        out_parent.mkdir()
        orphans_and_live = self._seed_orphans_and_live(out_parent)
        bin_dir = base / "bin"
        bin_dir.mkdir()
        report = base / "docker-report.json"
        self._write_fake_docker(bin_dir, report, "cw")

        output = out_parent / "cw-runtime-x86_64"
        result = subprocess.run(
            [
                "bash", str(repo / "scripts/ci/release/build-runtime-cw.sh"),
                "--target", "x86_64-unknown-linux-musl",
                "--version", "v1.2.3",
                "--rust-std", str(paths["rust_std_aarch64"]),
                "--rust-std", str(paths["rust_std_x86_64"]),
                "--protoc-zip", str(paths["protoc"]),
                "--zig", str(paths["zig"]),
                "--cargo-cache", str(cache),
                "--output", str(output),
            ],
            capture_output=True, text=True, check=False,
            env={"PATH": f"{bin_dir}:/usr/bin:/bin", "CI": "true"},
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue((output / "runtime.pack").is_file())
        data = json.loads(report.read_text())
        self.assertEqual(data["env"].get("CARGO_CACHE_SEEDED"), "1")
        self.assertEqual(
            data["seeded"],
            {
                "registry/cache/index.crates.io-abc/serde-1.0.0.crate": "compact-crate-bytes\n",
                "registry/index/index.crates.io-abc/.cache/se/rd/serde": "compact-index-bytes\n",
                "git/db/regorus-1234/HEAD": "ref: refs/heads/main\n",
            },
        )
        for rel, expected_bytes in data["seeded"].items():
            src_path = cache / rel
            src_st = src_path.lstat()
            self.assertEqual(data["seeded_inodes"][rel], [src_st.st_dev, src_st.st_ino], rel)
            self.assertEqual(src_path.read_text(), expected_bytes, rel)
        self.assertFalse(any(str(cache) in m for m in data["mounts"]), data["mounts"])
        check = json.loads(pack_check.read_text())
        self.assertEqual(
            check,
            {
                "target_exists": False,
                "cargo_home_exists": False,
                "tools_exists": False,
                "home_exists": False,
                "build_home_exists": False,
                "artifact_exists": True,
            },
        )
        for orphan in orphans_and_live[:3]:
            self.assertFalse(orphan.exists(), f"orphan was not swept: {orphan}")
        self.assertTrue(orphans_and_live[3].exists(), "live sibling scratch dir was swept")
        self.assertEqual(sorted(p.name for p in out_parent.iterdir()), [".guest-root.live", "cw-runtime-x86_64"])
        for expected in ("(start): df -h", "(start): df -i", "(end): df -h", "(end): df -i"):
            self.assertIn(expected, result.stdout)
        cw_script = (ROOT / "scripts/ci/release/build-runtime-cw.sh").read_text()
        self.assertIn("rm -rf /tmp/rust-std-extract/*", cw_script)
        cw_cleanup = cw_script.split("\ncleanup() {\n", 1)[1].split("\n}\n", 1)[0]
        self.assertLess(cw_cleanup.index('rm -rf "$scratch"'), cw_cleanup.index("log_disk_usage end"))

    def test_compact_cache_seeding_handles_missing_git_and_skips_symlinks(self):
        base = fx.scratch("runtime-cache-edge.")
        self.addCleanup(shutil.rmtree, base)
        repo, paths = self._make_synthetic_repo(base)
        cache = base / "cargo-cache"
        self._populate_cargo_cache(cache, include_git=False, symlink_index=True)
        out_parent = base / "out"
        out_parent.mkdir()
        bin_dir = base / "bin"
        bin_dir.mkdir()
        report = base / "docker-report.json"
        self._write_fake_docker(bin_dir, report, "guest-root")

        output = out_parent / "initramfs.cpio"
        result = subprocess.run(
            [
                "bash", str(repo / "scripts/ci/release/build-runtime-guest-root.sh"),
                "--target", "x86_64-unknown-linux-musl",
                "--busybox", str(paths["busybox"]),
                "--runc", str(paths["runc"]),
                "--rust-std", str(paths["rust_std_aarch64"]),
                "--rust-std", str(paths["rust_std_x86_64"]),
                "--protoc-zip", str(paths["protoc"]),
                "--cargo-cache", str(cache),
                "--output", str(output),
            ],
            capture_output=True, text=True, check=False,
            env={"PATH": f"{bin_dir}:/usr/bin:/bin", "CI": "true"},
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        data = json.loads(report.read_text())
        self.assertEqual(
            data["seeded"],
            {"registry/cache/index.crates.io-abc/serde-1.0.0.crate": "compact-crate-bytes\n"},
        )

    def test_orchestrator_sweeps_orphans_logs_disk_diagnostics_and_bounds_scratch(self):
        base = fx.scratch("runtime-orchestrator-scratch.")
        self.addCleanup(shutil.rmtree, base)
        repo = base / "repo"
        for rel in (
            "scripts/ci/release/build-local-runtime.sh",
            "scripts/dev/cpu-slice.sh",
        ):
            dst = repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)
        # Stub local_runtime_parts.py so the orchestrator stops deterministically
        # at the first cache lookup with zero network I/O.
        (repo / "scripts/ci/release/local_runtime_parts.py").write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'recipe':\n"
            "    print('a' * 64)\n"
            "    sys.exit(0)\n"
            "if cmd in ('present', 'fetch'):\n"
            "    sys.exit(3)\n"
            "sys.exit(1)\n"
        )
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()

        out_parent = base / "out-parent"
        out_parent.mkdir()
        host = socket.gethostname()
        orphans = [
            out_parent / ".codewire-local-runtime.orphan1",
            out_parent / ".guest-root.orphan2",
            out_parent / ".cw-runtime.orphan3",
        ]
        for orphan in orphans:
            orphan.mkdir()
            (orphan / "stale").write_text("stale\n")
        live = out_parent / ".codewire-local-runtime.live"
        live.mkdir()
        (live / ".pid").write_text(f"{host}:{os.getpid()}\n")

        environment = {**os.environ, "CI": "true", "LOCAL_RUNTIME_NO_BUILD": "1"}
        result = subprocess.run(
            ["bash", str(repo / "scripts/ci/release/build-local-runtime.sh"), "linux",
             "--source-sha", head, "--version", "v1.2.3", "--output", str(out_parent / "out")],
            capture_output=True, text=True, check=False, env=environment, timeout=30,
        )
        # Stub fetch returns 3 (cache miss); LOCAL_RUNTIME_NO_BUILD=1 exits 4
        # immediately after sweeping orphans and logging start/end diagnostics.
        self.assertEqual(result.returncode, 4, result.stderr + result.stdout)
        for orphan in orphans:
            self.assertFalse(orphan.exists(), f"orphan was not swept: {orphan}")
        self.assertTrue(live.exists(), "live orchestrator scratch dir was swept")
        for expected in (
            "swept 3 orphaned scratch dir(s)",
            "disk space (start): df -h",
            "inodes (start): df -i",
            "disk space (end): df -h",
            "inodes (end): df -i",
        ):
            self.assertIn(expected, result.stdout)
        # Own scratch dir is cleaned up on exit; only live sibling and empty output dir remain.
        self.assertEqual(sorted(p.name for p in out_parent.iterdir()), [".codewire-local-runtime.live", "out"])

        orchestrator = (ROOT / "scripts/ci/release/build-local-runtime.sh").read_text()
        self.assertIn('rm -rf \\"\\$PREP/cargo-home/registry/src\\" \\"\\$PREP/cargo-home/git/checkouts\\"', orchestrator)
        self.assertIn('rm -rf "${work:?}/rust-cache"', orchestrator)

    def _make_orchestrator_harness(self, base, *, fail_first_cw=False, fail_first_guest=False):
        repo = base / "repo"
        for rel in (
            "scripts/ci/release/build-local-runtime.sh",
            "scripts/ci/release/runtime-container.sh",
            "scripts/ci/release/local-runtime-sources.json",
            "scripts/dev/cpu-slice.sh",
        ):
            dst = repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)

        events = base / "events.jsonl"
        (repo / "scripts/ci/release/local_runtime_parts.py").write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'recipe':\n"
            "    print('a' * 64)\n"
            "    sys.exit(0)\n"
            "if cmd == 'present':\n"
            "    sys.exit(0)\n"
            "if cmd == 'fetch':\n"
            "    d = Path(sys.argv[sys.argv.index('--dir') + 1])\n"
            "    d.mkdir(parents=True, exist_ok=True)\n"
            "    sys.exit(0)\n"
            "sys.exit(1)\n"
        )
        fetch_pinned = repo / "scripts/ci/release/fetch-pinned.sh"
        fetch_pinned.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "target=\"$3\"\n"
            "case \"$target\" in\n"
            "  *.apk)\n"
            "    tmp=\"$(mktemp -d)\"\n"
            "    mkdir -p \"$tmp/bin\"\n"
            "    printf 'busybox\\n' >\"$tmp/bin/busybox.static\"\n"
            "    tar -czf \"$target\" -C \"$tmp\" bin/busybox.static\n"
            "    rm -rf \"$tmp\" ;;\n"
            "  *) printf 'fetched\\n' >\"$target\" ;;\n"
            "esac\n"
        )
        fetch_pinned.chmod(0o755)
        (repo / "scripts/ci/release/local_runtime_sources.py").write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            "out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
            "out.mkdir(parents=True, exist_ok=True)\n"
        )
        (repo / "scripts/dev/linux-local-runtime.py").write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            "out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
            "out.mkdir(parents=True, exist_ok=True)\n"
        )
        active_file = base / "cargo-active"
        out_root = base / "out-parent"
        guest_stub = repo / "scripts/ci/release/build-runtime-guest-root.sh"
        guest_stub.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, shutil, sys, time\n"
            "from pathlib import Path\n"
            "target = sys.argv[sys.argv.index('--target') + 1]\n"
            "out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
            f"active = Path({str(active_file)!r})\n"
            f"out_root = Path({str(out_root)!r})\n"
            "overlap_with = active.read_text() if active.exists() else None\n"
            "lingering_scratch = sorted(\n"
            "    str(p.relative_to(out_root)) for p in out_root.rglob('*')\n"
            "    if p.is_dir() and (p.name.startswith('.guest-root.') or p.name.startswith('.cw-runtime.'))\n"
            ")\n"
            "active.write_text(f'guest-root:{target}')\n"
            "scratch = out.parent / f'.guest-root.{target}'\n"
            "scratch.mkdir()\n"
            "try:\n"
            "    time.sleep(0.15)\n"
            f"    with open({str(events)!r}, 'a') as fh:\n"
            "        fh.write(json.dumps({\n"
            "            'kind': 'guest-root', 'target': target,\n"
            "            'cargo_build_jobs': os.environ.get('CARGO_BUILD_JOBS', ''),\n"
            "            'out_parent': str(out.parent),\n"
            "            'overlap_with': overlap_with,\n"
            "            'lingering_scratch': lingering_scratch,\n"
            "        }) + '\\n')\n"
            f"    if {fail_first_guest!r}:\n"
            "        sys.exit(1)\n"
            "    out.write_bytes(b'initramfs\\n')\n"
            "finally:\n"
            "    shutil.rmtree(scratch, ignore_errors=True)\n"
            "    active.unlink(missing_ok=True)\n"
        )
        guest_stub.chmod(0o755)
        cw_stub = repo / "scripts/ci/release/build-runtime-cw.sh"
        cw_stub.write_text(
            "#!/usr/bin/env python3\n"
            "import json, shutil, sys, time\n"
            "from pathlib import Path\n"
            "target = sys.argv[sys.argv.index('--target') + 1]\n"
            "jobs = sys.argv[sys.argv.index('--jobs') + 1]\n"
            "out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
            f"active = Path({str(active_file)!r})\n"
            f"out_root = Path({str(out_root)!r})\n"
            "overlap_with = active.read_text() if active.exists() else None\n"
            "lingering_scratch = sorted(\n"
            "    str(p.relative_to(out_root)) for p in out_root.rglob('*')\n"
            "    if p.is_dir() and (p.name.startswith('.guest-root.') or p.name.startswith('.cw-runtime.'))\n"
            ")\n"
            "active.write_text(f'cw:{target}')\n"
            "scratch = out.parent / f'.cw-runtime.{target}'\n"
            "scratch.mkdir()\n"
            "try:\n"
            "    time.sleep(0.15)\n"
            f"    with open({str(events)!r}, 'a') as fh:\n"
            "        fh.write(json.dumps({\n"
            "            'kind': 'cw', 'target': target, 'jobs': jobs,\n"
            "            'out_parent': str(out.parent),\n"
            "            'overlap_with': overlap_with,\n"
            "            'lingering_scratch': lingering_scratch,\n"
            "        }) + '\\n')\n"
            f"    if {fail_first_cw!r}:\n"
            "        sys.exit(1)\n"
            "    out.mkdir(parents=True, exist_ok=True)\n"
            "    (out / 'cw-runtime.lock.json').write_text('{}')\n"
            "    (out / 'runtime.pack').write_bytes(b'pack\\n')\n"
            "finally:\n"
            "    shutil.rmtree(scratch, ignore_errors=True)\n"
            "    active.unlink(missing_ok=True)\n"
        )
        cw_stub.chmod(0o755)
        bin_dir = base / "bin"
        bin_dir.mkdir()
        docker = bin_dir / "docker"
        docker.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "env_map = {}\n"
            "i = 0\n"
            "while i < len(args):\n"
            "    if args[i] == '-e' and i + 1 < len(args):\n"
            "        if '=' in args[i + 1]:\n"
            "            k, v = args[i + 1].split('=', 1)\n"
            "            env_map[k] = v\n"
            "        i += 2\n"
            "    else:\n"
            "        i += 1\n"
            "prep = Path(env_map['PREP'])\n"
            "(prep / 'cargo-home').mkdir(parents=True, exist_ok=True)\n"
            "(prep / 'tools' / 'bin').mkdir(parents=True, exist_ok=True)\n"
            "zb = prep / 'tools' / 'bin' / 'cargo-zigbuild'\n"
            "zb.write_text('#!/bin/sh\\nexit 0\\n')\n"
            "zb.chmod(0o755)\n"
            f"with open({str(events)!r}, 'a') as fh:\n"
            "    fh.write(json.dumps({'kind': 'prepare', 'fetch_targets': env_map.get('FETCH_TARGETS', ''), 'jobs': env_map.get('JOBS', '')}) + '\\n')\n"
        )
        docker.chmod(0o755)
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        return repo, bin_dir, head, events

    def test_orchestrator_parallelizes_full_and_single_target_builds(self):
        base = fx.scratch("runtime-orchestrator-serial.")
        self.addCleanup(shutil.rmtree, base)
        repo, bin_dir, head, events_path = self._make_orchestrator_harness(base)
        out_parent = base / "out-parent"
        out_parent.mkdir()
        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(base),
            "CI": "true",
        }
        result = subprocess.run(
            ["bash", str(repo / "scripts/ci/release/build-local-runtime.sh"), "linux",
             "--source-sha", head, "--version", "v1.2.3", "--output", str(out_parent / "out")],
            capture_output=True, text=True, check=False, env=env, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        records = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
        prep = [r for r in records if r["kind"] == "prepare"]
        self.assertEqual(len(prep), 1)
        self.assertEqual(
            prep[0]["fetch_targets"],
            "x86_64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl",
        )
        self.assertEqual(prep[0]["jobs"], "16")
        builds = [r for r in records if r["kind"] in ("guest-root", "cw")]
        # All four independent builds run side by side in disjoint staging
        # directories so orphan-scratch sweeps cannot race, then move outputs
        # into their final locations.
        self.assertEqual(
            sorted((r["kind"], r["target"]) for r in builds),
            [
                ("cw", "aarch64-unknown-linux-musl"),
                ("cw", "x86_64-unknown-linux-musl"),
                ("guest-root", "aarch64-unknown-linux-musl"),
                ("guest-root", "x86_64-unknown-linux-musl"),
            ],
        )
        self.assertEqual(len({r["out_parent"] for r in builds}), 4)
        self.assertTrue((out_parent / "out" / "initramfs.cpio").is_file())
        self.assertTrue((out_parent / "out" / "cw-runtime-aarch64" / "cw-runtime.lock.json").is_file())
        self.assertTrue((out_parent / "out" / "cw-runtime-aarch64" / "runtime.pack").is_file())
        self.assertTrue((out_parent / "out" / "linux-x86_64").is_dir())
        guests = {r["target"]: r for r in builds if r["kind"] == "guest-root"}
        for r in guests.values():
            self.assertEqual(r["cargo_build_jobs"], "6")
        cws = [r for r in builds if r["kind"] == "cw"]
        for r in cws:
            self.assertEqual(r["jobs"], "16")

        # Single-target mode runs x86_64 cw-runtime and guest-root side by side
        # in disjoint staging directories with the default 4-job budget and
        # excludes aarch64.
        events_path.unlink()
        x86_only = subprocess.run(
            ["bash", str(repo / "scripts/ci/release/build-local-runtime.sh"), "linux",
             "--source-sha", head, "--version", "v1.2.3", "--output", str(out_parent / "out-x86")],
            capture_output=True, text=True, check=False,
            env={**env, "LOCAL_RUNTIME_LINUX_X86_64_ONLY": "1"}, timeout=30,
        )
        self.assertEqual(x86_only.returncode, 0, x86_only.stderr + x86_only.stdout)
        x86_records = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
        x86_prep = [r for r in x86_records if r["kind"] == "prepare"]
        self.assertEqual(x86_prep[0]["jobs"], "4")
        x86_builds = [r for r in x86_records if r["kind"] in ("guest-root", "cw")]
        self.assertEqual(
            sorted((r["kind"], r["target"]) for r in x86_builds),
            [("cw", "x86_64-unknown-linux-musl"), ("guest-root", "x86_64-unknown-linux-musl")],
        )
        self.assertEqual(len({r["out_parent"] for r in x86_builds}), 2)
        x86_cw = next(r for r in x86_builds if r["kind"] == "cw")
        x86_guest = next(r for r in x86_builds if r["kind"] == "guest-root")
        self.assertEqual(x86_cw["jobs"], "4")
        self.assertEqual(x86_guest["cargo_build_jobs"], "4")

    def test_orchestrator_parallel_and_serialized_cargo_builds_fail_cleanly(self):
        # Failure in any parallel leg fails the side_by_side run cleanly without
        # packing linux-x86_64, while honoring LOCAL_RUNTIME_JOBS across all builds.
        base = fx.scratch("runtime-orchestrator-failfast-guest.")
        self.addCleanup(shutil.rmtree, base)
        repo, bin_dir, head, events_path = self._make_orchestrator_harness(base, fail_first_guest=True)
        out_parent = base / "out-parent"
        out_parent.mkdir()
        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(base),
            "CI": "true",
            "LOCAL_RUNTIME_JOBS": "3",
        }
        result = subprocess.run(
            ["bash", str(repo / "scripts/ci/release/build-local-runtime.sh"), "linux",
             "--source-sha", head, "--version", "v1.2.3", "--output", str(out_parent / "out")],
            capture_output=True, text=True, check=False, env=env, timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((out_parent / "out" / "linux-x86_64").exists())
        records = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
        prep = [r for r in records if r["kind"] == "prepare"]
        self.assertEqual(prep[0]["jobs"], "3")
        builds = [r for r in records if r["kind"] in ("guest-root", "cw")]
        guest_builds = [r for r in builds if r["kind"] == "guest-root"]
        self.assertTrue(guest_builds, f"expected guest-root builds before failing: {builds}")
        for r in guest_builds:
            self.assertEqual(r["cargo_build_jobs"], "3")
        cw_builds = [r for r in builds if r["kind"] == "cw"]
        for r in cw_builds:
            self.assertEqual(r["jobs"], "3")

        # In single-target mode, failure in cw_runtime fails the side_by_side
        # run cleanly without packing linux-x86_64, while honoring LOCAL_RUNTIME_JOBS.
        base2 = fx.scratch("runtime-orchestrator-failfast-cw.")
        self.addCleanup(shutil.rmtree, base2)
        repo2, bin_dir2, head2, events_path2 = self._make_orchestrator_harness(base2, fail_first_cw=True)
        out_parent2 = base2 / "out-parent"
        out_parent2.mkdir()
        env2 = {
            "PATH": f"{bin_dir2}:/usr/bin:/bin",
            "HOME": str(base2),
            "CI": "true",
            "LOCAL_RUNTIME_JOBS": "3",
            "LOCAL_RUNTIME_LINUX_X86_64_ONLY": "1",
        }
        result2 = subprocess.run(
            ["bash", str(repo2 / "scripts/ci/release/build-local-runtime.sh"), "linux",
             "--source-sha", head2, "--version", "v1.2.3", "--output", str(out_parent2 / "out")],
            capture_output=True, text=True, check=False, env=env2, timeout=30,
        )
        self.assertNotEqual(result2.returncode, 0)
        self.assertFalse((out_parent2 / "out" / "linux-x86_64").exists())
        records2 = [json.loads(line) for line in events_path2.read_text().splitlines() if line.strip()]
        builds2 = [r for r in records2 if r["kind"] in ("guest-root", "cw")]
        cw_builds2 = [r for r in builds2 if r["kind"] == "cw"]
        self.assertEqual([(r["kind"], r["target"]) for r in cw_builds2], [("cw", "x86_64-unknown-linux-musl")])
        self.assertEqual(cw_builds2[0]["jobs"], "3")

    def test_no_build_reports_all_missing_parts_and_recipes(self):
        base = fx.scratch("runtime-missing-parts.")
        self.addCleanup(shutil.rmtree, base)
        repo, bin_dir, head, _ = self._make_orchestrator_harness(base)
        recipes = {
            "kernel-arm64": "1" * 64,
            "kernel-x86_64": "2" * 64,
            "cloud-hypervisor-x86_64": "93a64d6d" + "3" * 56,
            "igvm-stage0-x86_64": "4" * 64,
        }
        missing_set = {"cloud-hypervisor-x86_64", "igvm-stage0-x86_64"}
        fetch_marker = base / "fetch-called"
        (repo / "scripts/ci/release/local_runtime_parts.py").write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            f"RECIPES = {recipes!r}\n"
            f"MISSING = {missing_set!r}\n"
            f"FETCH_MARKER = Path({str(fetch_marker)!r})\n"
            "cmd = sys.argv[1]\n"
            "part = sys.argv[sys.argv.index('--part') + 1]\n"
            "if cmd == 'recipe':\n"
            "    print(RECIPES[part])\n"
            "    sys.exit(0)\n"
            "if cmd == 'present':\n"
            "    sys.exit(3 if part in MISSING else 0)\n"
            "if cmd == 'fetch':\n"
            "    FETCH_MARKER.write_text(part)\n"
            "    sys.exit(3 if part in MISSING else 0)\n"
            "sys.exit(1)\n"
        )
        out_parent = base / "out-parent"
        out_parent.mkdir()
        missing_file = base / "missing-parts.txt"
        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(base),
            "CI": "true",
            "LOCAL_RUNTIME_NO_BUILD": "1",
            "LOCAL_RUNTIME_LINUX_X86_64_ONLY": "1",
            "LOCAL_RUNTIME_MISSING_PARTS_FILE": str(missing_file),
        }
        result = subprocess.run(
            ["bash", str(repo / "scripts/ci/release/build-local-runtime.sh"), "linux",
             "--source-sha", head, "--version", "v1.2.3", "--output", str(out_parent / "out")],
            capture_output=True, text=True, check=False, env=env, timeout=30,
        )
        self.assertEqual(result.returncode, 4, result.stderr + result.stdout)
        self.assertFalse(fetch_marker.exists(), "LOCAL_RUNTIME_NO_BUILD=1 should check presence before fetching blobs")
        self.assertIn(f"cloud-hypervisor-x86_64 (recipe {recipes['cloud-hypervisor-x86_64']})", result.stderr)
        self.assertIn(f"igvm-stage0-x86_64 (recipe {recipes['igvm-stage0-x86_64']})", result.stderr)
        self.assertNotIn("kernel-arm64", result.stderr)
        self.assertNotIn("kernel-x86_64", result.stderr)
        self.assertIn("cli-release.yaml populates cw/v1/runtime-parts/", result.stderr)
        self.assertEqual(
            missing_file.read_text().splitlines(),
            [
                f"cloud-hypervisor-x86_64 {recipes['cloud-hypervisor-x86_64']}",
                f"igvm-stage0-x86_64 {recipes['igvm-stage0-x86_64']}",
            ],
        )

        # --check also reports exact missing parts and recipes.
        missing_file.unlink()
        check_res = subprocess.run(
            ["bash", str(repo / "scripts/ci/release/build-local-runtime.sh"), "linux", "--check"],
            capture_output=True, text=True, check=False, env=env, timeout=30,
        )
        self.assertEqual(check_res.returncode, 4, check_res.stderr + check_res.stdout)
        self.assertIn(f"cloud-hypervisor-x86_64 (recipe {recipes['cloud-hypervisor-x86_64']})", check_res.stderr)
        self.assertIn(f"igvm-stage0-x86_64 (recipe {recipes['igvm-stage0-x86_64']})", check_res.stderr)
        self.assertEqual(
            missing_file.read_text().splitlines(),
            [
                f"cloud-hypervisor-x86_64 {recipes['cloud-hypervisor-x86_64']}",
                f"igvm-stage0-x86_64 {recipes['igvm-stage0-x86_64']}",
            ],
        )

    def _make_fake_initramfs_toolchain(self, base):
        bin_dir = base / "fake-bin"
        bin_dir.mkdir(parents=True)
        sysroot = base / "fake-sysroot"
        host = "x86_64-unknown-linux-gnu"
        rust_tools = sysroot / "lib" / "rustlib" / host / "bin"
        rust_tools.mkdir(parents=True)
        lld = rust_tools / "rust-lld"
        lld.write_text("#!/bin/sh\nexit 0\n")
        lld.chmod(0o755)
        for target in ("aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"):
            libdir = sysroot / "lib" / "rustlib" / target / "lib"
            libdir.mkdir(parents=True)
            (libdir / "libstd-fake.rlib").write_bytes(b"rlib\n")

        rustc = bin_dir / "rustc"
        rustc.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            f"sysroot = {str(sysroot)!r}\n"
            f"host = {host!r}\n"
            "args = sys.argv[1:]\n"
            "if args == ['-Vv']:\n"
            "    print('rustc 1.100.0 (fake)')\n"
            "    print('release: 1.100.0')\n"
            "    print(f'host: {host}')\n"
            "elif args == ['--print', 'sysroot']:\n"
            "    print(sysroot)\n"
            "elif len(args) == 4 and args[0] == '--target' and args[2:] == ['--print', 'target-libdir']:\n"
            "    print(f'{sysroot}/lib/rustlib/{args[1]}/lib')\n"
            "else:\n"
            "    sys.exit(2)\n"
        )
        rustc.chmod(0o755)

        protoc = bin_dir / "protoc"
        protoc.write_text("#!/bin/sh\necho 'libprotoc 35.1'\n")
        protoc.chmod(0o755)

        readelf = bin_dir / "readelf"
        readelf.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            "flag, path = sys.argv[1], Path(sys.argv[2])\n"
            "data = path.read_bytes()\n"
            "if flag == '-hW':\n"
            "    if b'ARCH:aarch64-unknown-linux-musl' in data:\n"
            "        print('  Machine: AArch64')\n"
            "    elif b'ARCH:x86_64-unknown-linux-musl' in data:\n"
            "        print('  Machine: Advanced Micro Devices X86-64')\n"
            "    else:\n"
            "        sys.exit(1)\n"
        )
        readelf.chmod(0o755)

        trace = base / "cargo-trace.jsonl"
        cargo = bin_dir / "cargo"
        cargo.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "if args == ['--version']:\n"
            "    print('cargo 1.100.0 (fake)')\n"
            "    sys.exit(0)\n"
            "if args and args[0] == 'tree':\n"
            "    sys.exit(0)\n"
            "if not (args and args[0] == 'build'):\n"
            "    sys.exit(2)\n"
            "target = args[args.index('--target') + 1]\n"
            "target_dir = Path(os.environ['CARGO_TARGET_DIR'])\n"
            "verify_work = target_dir.parent\n"
            "snapshot = {}\n"
            "for tree_name in ('target-a', 'target-b'):\n"
            "    tree = verify_work / tree_name\n"
            "    if tree.exists():\n"
            "        snapshot[tree_name] = sorted(p.name for p in tree.iterdir())\n"
            "record = {\n"
            "    'tree': target_dir.name,\n"
            "    'target': target,\n"
            "    'target_dir': str(target_dir),\n"
            "    'rustflags': os.environ.get('RUSTFLAGS', ''),\n"
            "    'existing_before': snapshot,\n"
            "}\n"
            f"with open({str(trace)!r}, 'a') as fh:\n"
            "    fh.write(json.dumps(record) + '\\n')\n"
            "(target_dir / 'release').mkdir(parents=True, exist_ok=True)\n"
            "(target_dir / 'release' / 'host-proc-macro.so').write_bytes(b'host-cache\\n')\n"
            "out_bin = target_dir / target / 'release' / 'codewire-vmm-guest-probe'\n"
            "out_bin.parent.mkdir(parents=True, exist_ok=True)\n"
            "(target_dir / target / 'release' / 'big.rmeta').write_bytes(b'x' * 1024)\n"
            "drift = (os.environ.get('FAKE_DRIFT') == '1' and target_dir.name == 'target-b'\n"
            "         and target == 'aarch64-unknown-linux-musl')\n"
            "if target == 'aarch64-unknown-linux-musl':\n"
            "    payload = b'ARCH:aarch64-unknown-linux-musl\\n'\n"
            "    payload += b'\\x00CWGUESTABI\\x00seed=17;cw_catalog=1;net=2\\x00\\n'\n"
            "    if drift:\n"
            "        payload += b'DRIFT\\n'\n"
            "    out_bin.write_bytes(payload)\n"
            "else:\n"
            "    script = (\n"
            "        '#!/usr/bin/env python3\\n'\n"
            "        '# ARCH:x86_64-unknown-linux-musl\\n'\n"
            "        'import sys\\n'\n"
            "        'from pathlib import Path\\n'\n"
            "        'assert sys.argv[1] == \"newc\"\\n'\n"
            "        'Path(sys.argv[3]).write_bytes(b\"NEWC:\" + Path(sys.argv[2]).read_bytes())\\n'\n"
            "    )\n"
            "    out_bin.write_text(script)\n"
            "out_bin.chmod(0o755)\n"
        )
        cargo.chmod(0o755)
        return bin_dir, trace

    def test_initramfs_verify_serial_uses_tmpdir_reclaims_each_target_and_keeps_reproducibility(self):
        base = fx.scratch("initramfs-serial.")
        self.addCleanup(shutil.rmtree, base)
        bin_dir, trace = self._make_fake_initramfs_toolchain(base)
        cargo_home = base / "cargo-home"
        cargo_home.mkdir()
        custom_tmp = base / "workspace-tmp"
        custom_tmp.mkdir()
        out_dir = base / "out"
        out_dir.mkdir()
        output = out_dir / "initramfs.cpio"
        script = str(ROOT / "scripts/ci/verify/build-local-vmm-initramfs.sh")
        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(base),
            "CARGO_HOME": str(cargo_home),
            "TMPDIR": str(custom_tmp),
        }

        result = subprocess.run(
            ["bash", script, "--verify", "--serial", "--target", "aarch64-unknown-linux-musl",
             "--output", str(output)],
            capture_output=True, text=True, check=False, env=env, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("static-musl reproducibility OK", result.stdout)
        self.assertTrue(output.is_file())
        records = [json.loads(line) for line in trace.read_text().splitlines() if line.strip()]
        self.assertEqual(
            [(r["tree"], r["target"]) for r in records],
            [
                ("target-a", "aarch64-unknown-linux-musl"),
                ("target-a", "x86_64-unknown-linux-musl"),
                ("target-b", "aarch64-unknown-linux-musl"),
                ("target-b", "x86_64-unknown-linux-musl"),
            ],
        )
        # All target trees sit under TMPDIR (never /tmp) and carry matching remap flags.
        resolved_tmp = str(custom_tmp.resolve())
        for r in records:
            self.assertTrue(r["target_dir"].startswith(resolved_tmp + "/codewire-local-vmm-initramfs."), r)
            self.assertIn(f"--remap-path-prefix={r['target_dir']}=/codewire-target", r["rustflags"])
        # Serial mode bounds peak disk to at most one target tree at a time:
        # 1) before target-a packer, aarch64 subtree is gone while host release/ stays;
        # 2) before target-b starts, target-a is completely gone;
        # 3) before target-b packer, aarch64 subtree is gone and target-a is still gone.
        self.assertEqual(records[0]["existing_before"], {})
        self.assertEqual(records[1]["existing_before"], {"target-a": ["release"]})
        self.assertEqual(records[2]["existing_before"], {})
        self.assertEqual(records[3]["existing_before"], {"target-b": ["release"]})
        self.assertEqual(list(custom_tmp.iterdir()), [])

        # Reproducibility still fails closed when tree B drifts from tree A.
        trace.unlink()
        drifted = subprocess.run(
            ["bash", script, "--verify", "--serial", "--target", "aarch64-unknown-linux-musl"],
            capture_output=True, text=True, check=False, env={**env, "FAKE_DRIFT": "1"}, timeout=30,
        )
        self.assertEqual(drifted.returncode, 1)
        self.assertIn("independent static guest builds are not byte-identical", drifted.stderr)
        self.assertEqual(list(custom_tmp.iterdir()), [])

        # Parallel mode (default) also reclaims both cross-target subtrees before building host packers.
        trace.unlink()
        parallel = subprocess.run(
            ["bash", script, "--verify", "--target", "aarch64-unknown-linux-musl"],
            capture_output=True, text=True, check=False, env=env, timeout=30,
        )
        self.assertEqual(parallel.returncode, 0, parallel.stderr + parallel.stdout)
        par_records = [json.loads(line) for line in trace.read_text().splitlines() if line.strip()]
        packer_records = [r for r in par_records if r["target"] == "x86_64-unknown-linux-musl"]
        self.assertEqual(len(packer_records), 2)
        for r in packer_records:
            for entries in r["existing_before"].values():
                self.assertNotIn("aarch64-unknown-linux-musl", entries, r)
        self.assertEqual(list(custom_tmp.iterdir()), [])

        # --serial is rejected in archive-only mode.
        probe_file = base / "probe"
        probe_file.write_bytes(b"probe\n")
        bad = subprocess.run(
            ["bash", script, "--probe", str(probe_file), "--output", str(out_dir / "bad.cpio"), "--serial"],
            capture_output=True, text=True, check=False, env=env, timeout=30,
        )
        self.assertEqual(bad.returncode, 2)


class SourcesTest(unittest.TestCase):
    def setUp(self):
        self.base = fx.scratch("runtime-sources.")
        self.addCleanup(shutil.rmtree, self.base)

    def test_pins_are_exact_and_agree_with_the_mac_tools(self):
        pins = sources.load_pins()
        self.assertEqual(set(pins["sources"]), {name for names in sources.SIDES.values() for name in names})
        self.assertEqual(sources.SIDES["linux-host"], ("cloud-hypervisor", "virtiofsd", "wirevm"))
        for tool, name in (("macos-ext4-tool", "e2fsprogs"), ("macos-git-tool", "git")):
            module = load_tool(tool)
            self.assertEqual((pins["sources"][name]["url"], pins["sources"][name]["sha256"],
                              pins["sources"][name]["version"]),
                             (module.SOURCE_URL, module.SOURCE_SHA256, module.VERSION))
        provenance = json.loads((ROOT / "scripts/ci/verify/linux-vmm-kernel/provenance.json").read_bytes())
        self.assertEqual(pins["kernel_bc"]["sha256"], provenance["bc_sha256"])
        self.assertTrue(pins["kernel_builder"]["image"].startswith("docker.io/library/archlinux@sha256:"))

    def test_initramfs_inputs_are_the_guest_root_pins(self):
        inputs = sources.load_pins()["initramfs_inputs"]
        script = (ROOT / "scripts/ci/verify/build-local-vmm-initramfs.sh").read_text()
        for target, prefix, arch, busybox_rev, runc in (
            ("aarch64-unknown-linux-musl", "ARM64", "aarch64", "r34", "arm64"),
            ("x86_64-unknown-linux-musl", "X86_64", "x86_64", "r34", "amd64"),
        ):
            pins = inputs[target]
            with self.subTest(target=target):
                self.assertIn(f"readonly {prefix}_RUNC_SHA256='{pins['runc']['sha256']}'", script)
                self.assertIn(f"readonly {prefix}_BUSYBOX_SHA256='{pins['busybox']['member_sha256']}'", script)
                self.assertIn(pins["busybox"]["sha256"], script)
                self.assertIn(pins["busybox"]["url"], script)
                self.assertEqual(pins["busybox"]["url"], "https://dl-cdn.alpinelinux.org/alpine/v3.23/main/"
                                                         f"{arch}/busybox-static-1.37.0-{busybox_rev}.apk")
                self.assertEqual(pins["busybox"]["member"], "bin/busybox.static")
                self.assertEqual(pins["runc"]["url"],
                                 f"https://github.com/opencontainers/runc/releases/download/v1.5.1/runc.{runc}")
        self.assertIn(inputs["aarch64-unknown-linux-musl"]["runc"]["url"], script)

    def test_linux_runtime_pins_are_what_admission_and_qualification_require(self):
        pins = sources.load_pins()
        host = pins["linux_runtime"]
        artifact = (ROOT / "crates/codewire-local-vmm/src/artifact.rs").read_text()
        self.assertIn(f'pub const CLOUD_HYPERVISOR_RELEASE: &str = "{host["cloud_hypervisor"]["version"]}";',
                      artifact)
        self.assertIn(f'pub const VIRTIOFSD_RELEASE: &str = "{host["virtiofsd"]["version"]}";', artifact)
        # Cloud Hypervisor v55.0 is built from the pinned vendored source tarball
        # with KVM SEV-SNP, IGVM, and fw_cfg enabled, and cached as a slow part.
        smoke = (ROOT / "scripts/ci/verify/smoke-local-vmm-cloud-hypervisor.sh").read_text()
        self.assertIn(f"readonly REQUIRED_CH_VERSION='{host['cloud_hypervisor']['version']}'", smoke)
        self.assertTrue(host["cloud_hypervisor"]["built_from_source"])
        self.assertEqual(host["cloud_hypervisor"]["features"],
                         ["io_uring", "kvm", "igvm", "sev_snp", "fw_cfg"])
        self.assertEqual(host["cloud_hypervisor"]["url"], "https://github.com/cloud-hypervisor/cloud-hypervisor/"
                                                          "releases/download/v55.0/cloud-hypervisor-v55.0.tar.xz")
        self.assertTrue(host["igvm_stage0"]["built_from_source"])
        self.assertEqual(host["igvm_stage0"]["cpucount"], 128)
        self.assertEqual(host["igvm_stage0"]["stage0_size"], 524288)
        self.assertEqual(host["igvm_stage0"]["stage0_sha256"],
                         "d5993096d26c78b2cd4eb1dabf164fd86c1eea140c233184f8f58e5b53d91ae0")
        self.assertEqual(host["igvm_stage0"]["output_size"], 201896)
        self.assertEqual(host["igvm_stage0"]["output_sha256"],
                         "9e55b718469dd61ddc6a16b863a48bda8347bc5fefd5028fbd4c9e881d114258")
        self.assertEqual(host["virtiofsd"]["member"], "target/x86_64-unknown-linux-musl/release/virtiofsd")
        self.assertTrue(host["virtiofsd"]["url"].startswith("https://gitlab.com/-/project/21523468/uploads/"))
        self.assertEqual(host["virtiofsd"]["release"], "https://gitlab.com/virtio-fs/virtiofsd/-/releases/v1.14.0")
        self.assertEqual(host["wirevm"]["version"], "v0.4.0")
        self.assertEqual(host["wirevm"]["url"],
                         "https://github.com/noeljackson/wirevm/releases/download/v0.4.0/wirevm-x86_64-linux")
        self.assertEqual(host["wirevm"]["release"], "https://github.com/noeljackson/wirevm/releases/tag/v0.4.0")
        self.assertEqual(host["wirevm"]["size"], 2903136)
        self.assertEqual(host["wirevm"]["sha256"],
                         "7e958121fa884a29831ba68a4b47a764f080a5776eabfc25f2313a77e2bdeed1")
        # Each host program's source is a component of the Linux target.
        for name, source in (("cloud_hypervisor", "cloud-hypervisor"), ("virtiofsd", "virtiofsd"),
                             ("wirevm", "wirevm")):
            self.assertEqual("v" + pins["sources"][source]["version"], host[name]["version"])

    def test_the_kernel_builder_installs_the_recorded_toolchains(self):
        # The builder installs exactly the toolchains the kernels' provenance
        # records: for x86_64 Arch gcc 16.1.1 built 2026-07-28 and binutils
        # 2.47, which the 2026/08/11 snapshot is the last to carry.
        pins = sources.load_pins()
        provenance = json.loads((ROOT / "scripts/ci/verify/linux-vmm-kernel/provenance.json").read_bytes())
        x86_64 = provenance["architectures"]["x86_64"]
        packages = pins["kernel_builder"]["packages"]
        self.assertEqual(x86_64["gcc_version"], "gcc (GCC) 16.1.1 20260728")
        self.assertTrue(packages["gcc"].startswith("16.1.1+"))
        self.assertEqual(x86_64["ld_version"], f"GNU ld (GNU Binutils) {packages['binutils'].split('-')[0]}")
        self.assertEqual(provenance["architectures"]["arm64"]["gcc_version"],
                         f"aarch64-linux-gnu-gcc (GCC) {packages['aarch64-linux-gnu-gcc'].split('-')[0]}")

    def test_pins_of_the_wrong_shape_are_refused(self):
        original = json.loads(sources.PINS.read_bytes())
        for name, change in (
            ("a guest root target is missing", lambda pins: pins["initramfs_inputs"].pop("x86_64-unknown-linux-musl")),
            ("an unpinned BusyBox member", lambda pins: pins["initramfs_inputs"]["x86_64-unknown-linux-musl"]
             ["busybox"].pop("member_sha256")),
            ("another Cloud Hypervisor release", lambda pins: pins["linux_runtime"]["cloud_hypervisor"]
             .__setitem__("version", "v52.0")),
            ("an unpinned virtiofsd member", lambda pins: pins["linux_runtime"]["virtiofsd"].pop("member_sha256")),
            ("an unsized Cloud Hypervisor", lambda pins: pins["linux_runtime"]["cloud_hypervisor"].pop("size")),
            ("another wirevm release", lambda pins: pins["linux_runtime"]["wirevm"].__setitem__("version", "v0.2.0")),
            ("an unsized wirevm", lambda pins: pins["linux_runtime"]["wirevm"].pop("size")),
            ("plain HTTP", lambda pins: pins["linux_runtime"]["virtiofsd"].__setitem__("url", "http://gitlab.com/x")),
            ("an unpinned zig", lambda pins: pins["cw_runtime_builder"]["zig"].pop("sha256")),
            ("a host source on no side", lambda pins: pins["sources"].__setitem__("qemu", pins["sources"]["runc"])),
        ):
            pins = json.loads(json.dumps(original))
            change(pins)
            path = self.base / f"{len(name)}-{abs(hash(name))}.json"
            path.write_text(json.dumps(pins))
            with self.subTest(name), self.assertRaises(sources.SourcesError):
                sources.load_pins(path)

    def synthetic(self):
        """Pins whose sources are served from memory."""
        served, pins = {}, json.loads(sources.PINS.read_bytes())
        for name, source in pins["sources"].items():
            if "url" in source:
                data = f"synthetic {name}\n".encode()
                source["url"] = f"https://example.invalid/{name}.tar.gz"
                source["sha256"] = hashlib.sha256(data).hexdigest()
                served[source["url"]] = data
            elif "aports" in source:
                files = {}
                for file in ("APKBUILD", "busyboxconfig", "0001-a.patch"):
                    data = f"{file}\n".encode()
                    files[file] = hashlib.sha256(data).hexdigest()
                    aports = source["aports"]
                    served[f"{aports['base']}/{aports['commit']}/{aports['path']}/{file}"] = data
                source["aports"]["files"] = files

        def fetch(url, digest):
            data = served[url]
            if hashlib.sha256(data).hexdigest() != digest:
                raise sources.SourcesError(f"{url} differs from its pinned SHA-256")
            return data
        return pins, served, fetch

    def test_alpine_build_files_assemble_deterministically(self):
        pins, _served, fetch = self.synthetic()
        entry = pins["sources"]["busybox-alpine-build"]
        first = sources.aports_tar("busybox-alpine-build", entry, fetch)
        self.assertEqual(first, sources.aports_tar("busybox-alpine-build", entry, fetch))
        with tarfile.open(fileobj=io.BytesIO(first)) as tar:
            members = tar.getmembers()
        self.assertEqual([member.name for member in members],
                         [f"busybox-alpine-build-1.37.0-r31/{file}" for file in ("0001-a.patch", "APKBUILD",
                                                                                 "busyboxconfig")])
        self.assertTrue(all(member.mode == 0o644 and member.mtime == 0 and member.uid == 0 for member in members))

    def test_alpine_build_files_fall_through_to_the_mirror_only_when_a_host_is_down(self):
        pins, served, fetch = self.synthetic()
        entry = pins["sources"]["busybox-alpine-build"]
        aports = entry["aports"]
        self.assertEqual(sources.aports_bases(aports),
                         ["https://gitlab.alpinelinux.org/alpine/aports/-/raw",
                          "https://raw.githubusercontent.com/alpinelinux/aports"])
        expected = sources.aports_tar("busybox-alpine-build", entry, fetch)
        primary, mirror = sources.aports_bases(aports)
        # The mirror serves the identical files at the same commit.
        for url, data in list(served.items()):
            if url.startswith(primary + "/"):
                served[mirror + url[len(primary):]] = data
        asked = []

        def primary_down(url, digest):
            asked.append(url)
            if url.startswith(primary + "/"):
                raise sources.SourcesUnavailable(f"{url}: HTTP Error 503")
            return fetch(url, digest)
        # The first host down: each file comes from the mirror, as the same tar,
        # and the dead host is asked exactly once, not once per file.
        self.assertEqual(sources.aports_tar("busybox-alpine-build", entry, primary_down), expected)
        self.assertEqual(len([url for url in asked if url.startswith(primary + "/")]), 1)
        self.assertEqual(len([url for url in asked if url.startswith(mirror + "/")]), len(aports["files"]))
        # Only within one tar: the next tar asks the primary host again.
        asked.clear()
        sources.aports_tar("busybox-alpine-build", entry, primary_down)
        self.assertEqual(len([url for url in asked if url.startswith(primary + "/")]), 1)
        # Bytes that differ from the pin are refused, on the first host or a
        # mirror; the next host is never asked to make up for them.
        for tampered_base in (primary, mirror):
            with self.subTest(tampered=tampered_base):
                tampered = dict(served)
                tampered[f"{tampered_base}/{aports['commit']}/{aports['path']}/APKBUILD"] = b"tampered\n"
                asked.clear()

                def serve(url, digest, tampered=tampered, down=(tampered_base == mirror)):
                    asked.append(url)
                    if down and url.startswith(primary + "/"):
                        raise sources.SourcesUnavailable(f"{url}: timed out")
                    data = tampered[url]
                    if hashlib.sha256(data).hexdigest() != digest:
                        raise sources.SourcesError(f"{url} differs from its pinned SHA-256")
                    return data
                with self.assertRaisesRegex(sources.SourcesError, "APKBUILD differs from its pinned SHA-256") as caught:
                    sources.aports_tar("busybox-alpine-build", entry, serve)
                self.assertNotIsInstance(caught.exception, sources.SourcesUnavailable)
                if tampered_base == primary:
                    self.assertNotIn(f"{mirror}/{aports['commit']}/{aports['path']}/APKBUILD", asked,
                                     "a refused file fell through to the mirror")

        asked.clear()

        def all_down(url, digest):
            asked.append(url)
            raise sources.SourcesUnavailable(f"{url}: unreachable")
        with self.assertRaisesRegex(sources.SourcesUnavailable, "no aports host served 0001-a.patch"):
            sources.aports_tar("busybox-alpine-build", entry, all_down)
        # Each host is asked once before the tar gives up.
        self.assertEqual(len(asked), 2)
        # The real downloader reports a transport failure as unavailable.
        with self.assertRaises(sources.SourcesUnavailable):
            sources.download("https://127.0.0.1:9/never", "0" * 64)

    def test_alpine_mirrors_must_be_distinct_https_hosts(self):
        for mirrors in (["http://raw.githubusercontent.com/alpinelinux/aports"],
                        ["https://gitlab.alpinelinux.org/alpine/aports/-/raw"],
                        ["https://raw.githubusercontent.com/alpinelinux/aports/"]):
            with self.subTest(mirrors=mirrors):
                pins = json.loads(sources.PINS.read_bytes())
                pins["sources"]["busybox-alpine-build"]["aports"]["mirrors"] = mirrors
                path = self.base / "pins.json"
                path.write_text(json.dumps(pins))
                with self.assertRaisesRegex(sources.SourcesError, "aports hosts must be distinct HTTPS bases"):
                    sources.load_pins(path)

    def test_each_side_writes_its_sources_and_components(self):
        pins, _served, fetch = self.synthetic()
        kernel = self.base / "kernel"
        kernel.mkdir()
        (kernel / "linux-source.tar.xz").write_bytes(b"synthetic linux source\n")
        linux = sources.fetch_side("linux", self.base / "linux", kernel, pins, fetch)
        host = sources.fetch_side("linux-host", self.base / "linux-host", None, pins, fetch)
        mac = sources.fetch_side("macos", self.base / "macos", None, pins, fetch)
        self.assertEqual([component["name"] for component in linux], list(sources.SIDES["linux"]))
        self.assertEqual([component["name"] for component in host], ["cloud-hypervisor", "virtiofsd", "wirevm"])
        self.assertEqual([component["file"] for component in host],
                         ["cloud-hypervisor.tar.gz", "virtiofsd.tar.gz", "wirevm.tar.gz"])
        self.assertEqual(host[1]["license"], "Apache-2.0 AND BSD-3-Clause")
        self.assertEqual([component["name"] for component in mac], ["e2fsprogs", "git"])
        listed = json.loads((self.base / "linux/components.json").read_bytes())
        self.assertEqual(listed, linux)
        self.assertEqual((self.base / "linux/linux-source.tar.xz").read_bytes(), b"synthetic linux source\n")
        self.assertEqual(listed[0]["license"], "GPL-2.0-only")
        with self.assertRaisesRegex(sources.SourcesError, "needs --kernel"):
            sources.fetch_side("linux", self.base / "no-kernel", None, pins, fetch)

    def test_a_source_that_differs_from_its_pin_is_refused(self):
        pins, served, fetch = self.synthetic()
        served[pins["sources"]["runc"]["url"]] = b"tampered\n"
        kernel = self.base / "kernel"
        kernel.mkdir()
        (kernel / "linux-source.tar.xz").write_bytes(b"x\n")
        with self.assertRaisesRegex(sources.SourcesError, "differs from its pinned"):
            sources.fetch_side("linux", self.base / "linux", kernel, pins, fetch)

    def test_cloud_hypervisor_vendored_sparse_patch_is_tracked_and_landlock_safe(self):
        patch_dir = ROOT / "scripts/ci/release/cloud-hypervisor-patches"
        patch_files = sorted(patch_dir.glob("*.patch"))
        self.assertGreater(len(patch_files), 0)
        part_files = set(parts.PARTS["cloud-hypervisor-x86_64"]["files"])
        for patch_file in patch_files:
            rel = str(patch_file.relative_to(ROOT))
            self.assertIn(rel, part_files)
        builder = (ROOT / "scripts/ci/release/build-runtime-cloud-hypervisor.sh").read_text()
        self.assertIn("cloud-hypervisor-patches", builder)
        self.assertIn('patch -p1 --batch --forward -d "$SCRATCH/src"', builder)
        sparse_patch = (
            patch_dir / "0001-vmm-support-sparse-migration-and-snapshots-for-MAP_PRIVATE.patch"
        ).read_text()
        self.assertIn("populated_ranges", sparse_patch)
        self.assertIn("/proc/self/pagemap", sparse_patch)
        self.assertIn('landlock.add_rule_with_access(pagemap_path, "r")', sparse_patch)

        external_uffd_patch = (
            patch_dir / "0002-vmm-support-external-uffd-vm-restore-handover.patch"
        ).read_text()
        self.assertIn("ExternalUffd", external_uffd_patch)
        self.assertIn("uffd_socket", external_uffd_patch)
        self.assertIn("USERFAULTFD_IOC_NEW", external_uffd_patch)
        self.assertIn("InvalidRestoreExternalUffdWithSevSnp", external_uffd_patch)

        cow_fail_closed_patch = (
            patch_dir
            / "0003-vmm-allow-cow-restore-with-idle-virtio-mem-and-fail-closed.patch"
        ).read_text()
        self.assertIn("RestoreCowUnsupported", cow_fail_closed_patch)
        self.assertIn("HotplugMethod::VirtioMem", cow_fail_closed_patch)
        self.assertIn("overlaps_virtio_mem", cow_fail_closed_patch)

        lazy_muxer_patch = (
            patch_dir
            / "0004-virtio-devices-vsock-allocate-muxer-maps-lazily.patch"
        ).read_text()
        self.assertIn("conn_map: HashMap::new()", lazy_muxer_patch)
        self.assertIn("listener_map: HashMap::new()", lazy_muxer_patch)
        self.assertIn("local_port_map: HashMap::new()", lazy_muxer_patch)

        vsock_window_patch = (
            patch_dir
            / "0005-virtio-devices-vsock-enlarge-credit-window-and-update-at-half-window.patch"
        ).read_text()
        self.assertIn("CONN_TX_BUF_SIZE: u32 = 256 * 1024", vsock_window_patch)
        self.assertIn("CONN_CREDIT_UPDATE_THRESHOLD: u32 = CONN_TX_BUF_SIZE / 2", vsock_window_patch)

        opt3_patch = (
            patch_dir / "0006-cargo-build-release-with-opt-level-3.patch"
        ).read_text()
        self.assertIn("opt-level = 3", opt3_patch)

        seccomp_bpf_patch = (
            patch_dir / "0007-vmm-precompile-static-seccomp-bpf-filters.patch"
        ).read_text()
        self.assertIn("seccomp_filters_precompiled.rs", seccomp_bpf_patch)
        self.assertIn("test_precompiled_seccomp_bpf_matches_dynamic_compiler", seccomp_bpf_patch)

        ready_fd_patch = (
            patch_dir / "0008-vmm-support-direct-restore-readiness-fd.patch"
        ).read_text()
        self.assertIn("pub ready_fd: ExternalFd", ready_fd_patch)
        self.assertIn('.add("ready_fd")', ready_fd_patch)

        state_bin_patch = (
            patch_dir / "0009-vmm-binary-snapshot-state-with-json-fallback.patch"
        ).read_text()
        self.assertIn('SNAPSHOT_STATE_BIN_FILE: &str = "state.bin"', state_bin_patch)
        self.assertIn('b"CWSNAP01"', state_bin_patch)

        parallel_restore_patch = (
            patch_dir / "0010-vmm-parallel-vcpu-restore-and-skip-redundant-work.patch"
        ).read_text()
        self.assertIn("VCPU_RESTORE_MIN_CHUNKS_PER_THREAD: usize = 1", parallel_restore_patch)
        self.assertIn("if self.read_only()", parallel_restore_patch)

        hot_prefault_patch = (
            patch_dir / "0011-vmm-optional-hot-working-set-cow-prefaulting.patch"
        ).read_text()
        self.assertIn('b"CWHOT001"', hot_prefault_patch)
        self.assertIn("libc::MADV_WILLNEED", hot_prefault_patch)

    def test_sparse_migration_smoke_verifier_enforces_pagemap_and_byte_budget(self):
        smoke_path = ROOT / "scripts/ci/verify/smoke-ch-sparse-migration.py"
        smoke_text = smoke_path.read_text()
        self.assertIn('"/proc/self/pagemap"', smoke_text)
        self.assertIn('"landlock_enable": True', smoke_text)
        self.assertIn('"shared": False', smoke_text)
        self.assertIn("sparse migration degraded", smoke_text)
        if os.name == "posix" and os.path.exists("/proc/self/pagemap"):
            with open("/proc/self/pagemap", "rb") as f:
                self.assertEqual(len(f.read(8)), 8)


if __name__ == "__main__":
    result = unittest.main(argv=[sys.argv[0], "-v"], exit=False).result
    print(f"test-local-runtime-parts: tests={result.testsRun} failures={len(result.failures)} "
          f"errors={len(result.errors)}")
    sys.exit(0 if result.wasSuccessful() and result.testsRun > 0 else 1)
