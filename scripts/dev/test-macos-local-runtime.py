#!/usr/bin/env python3
"""Portable tests for macos-local-runtime.py; swift and codesign are mocked."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock


SOURCE = Path(__file__).with_name("macos-local-runtime.py").resolve()
REPOSITORY = SOURCE.parents[2]
SPEC = importlib.util.spec_from_file_location("macos_local_runtime", SOURCE)
assert SPEC and SPEC.loader
runtime = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runtime)
EXT4_SPEC = importlib.util.spec_from_file_location("macos_ext4_tool", SOURCE.with_name("macos-ext4-tool.py"))
assert EXT4_SPEC and EXT4_SPEC.loader
ext4_tool = importlib.util.module_from_spec(EXT4_SPEC)
EXT4_SPEC.loader.exec_module(ext4_tool)
LIBSYSTEM = "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1351.0.0)\n"
GIT_SPEC = importlib.util.spec_from_file_location("macos_git_tool", SOURCE.with_name("macos-git-tool.py"))
assert GIT_SPEC and GIT_SPEC.loader
git_tool = importlib.util.module_from_spec(GIT_SPEC)
GIT_SPEC.loader.exec_module(git_tool)


def elf(machine: int = 183, interpreter: bool = False) -> bytes:
    """A minimal little-endian ELF64 executable with one program header."""
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    header[16:18] = (2).to_bytes(2, "little")
    header[18:20] = machine.to_bytes(2, "little")
    header[32:40] = (64).to_bytes(8, "little")
    header[54:56] = (56).to_bytes(2, "little")
    header[56:58] = (1).to_bytes(2, "little")
    program = bytearray(56)
    program[:4] = (3 if interpreter else 1).to_bytes(4, "little")
    return bytes(header + program) + b"payload"


def guest_root(**overrides) -> bytes:
    parts = {"init": elf() + b"init", "busybox": elf() + b"busybox", "runc": elf() + b"runc"}
    parts.update(overrides)
    return runtime.canonical_guest_root(parts["init"], parts["busybox"], parts["runc"])


def cw_runtime(directory: Path, target: str = "aarch64-unknown-linux-musl", payload: bytes = None,
               corrupt: bool = False) -> Path:
    """A sealed runtime pack and lock in the shape cw-runtime-image.py pack writes."""
    payload = elf() + b"cw" if payload is None else payload
    index = "1" * 64
    provenance = json.dumps({"schema_version": 1, "image_index_sha256": index,
                             "payload": {"target": target, "sha256": hashlib.sha256(payload).hexdigest(),
                                         "size": len(payload)}}).encode()
    pack = b"CWRPACK1" + len(provenance).to_bytes(8, "little") + len(payload).to_bytes(8, "little")
    pack += provenance + payload
    lock = {"schema_version": 1, "image_index_sha256": index,
            "pack": {"path": "runtime.pack", "size": len(pack), "sha256": hashlib.sha256(pack).hexdigest()}}
    directory.mkdir()
    (directory / "runtime.pack").write_bytes(pack[:-1] + b"X" if corrupt else pack)
    (directory / "cw-runtime.lock.json").write_text(json.dumps(lock) + "\n")
    return directory


def kernel_image() -> bytes:
    image = bytearray(4096)
    image[0x38:0x3C] = b"ARM\x64"
    return bytes(image)


def macho(tag: bytes) -> bytes:
    words = (0xFEEDFACF, 0x0100000C, 0, 2)
    return b"".join(word.to_bytes(4, "little") for word in words) + tag


SIGNATURE = b"\nFAKE-ADHOC-SIGNATURE\n"


def signed(data: bytes, identifier: bytes = b"sh.codewire.vz-runner", authority: bytes = b"adhoc",
           hardened: bool = True, entitlements: bytes = None) -> bytes:
    """`data` with a fake signature FakeTools reads back: its flags, identifier,
    authority (adhoc, or developer-id:TEAM[:timestamp]) and entitlements."""
    adhoc = authority == b"adhoc"
    flags = {(True, True): b"0x10002(adhoc,runtime)", (True, False): b"0x2(adhoc)",
             (False, True): b"0x10000(runtime)", (False, False): b"0x0(none)"}[(adhoc, hardened)]
    entitlements = runtime.ENTITLEMENTS.read_bytes() if entitlements is None else entitlements
    return SIGNATURE.join((data, flags, identifier, authority, entitlements))


def developer_id_helper(path: Path, team: bytes = b"PXQZM3GLP5", timestamp: bool = True, **signature) -> Path:
    """A release's helper as sign-macos-helper.sh hands it over."""
    authority = b"developer-id:" + team + (b":timestamp" if timestamp else b"")
    path.write_bytes(signed(macho(b"release-helper"), authority=authority, **signature))
    return path


REVISION = "c" * 40


class FakeTools:
    """In-process stand-ins for `swift build`, `/usr/bin/codesign`, git and cw."""

    def __init__(self, scratch: Path):
        self.bin = scratch / "swift-bin"
        self.calls = []
        self.helper = macho(b"helper-one")
        self.signed_entitlements = None
        self.hardened = None
        self.cw_status = 0
        self.installed = None
        self.dependencies = {}
        self.unsigned = set()
        self.git_version = b"git version 2.56.0\n"

    def run(self, argv, **_kwargs):
        self.calls.append(list(argv))
        if argv[0] == runtime.SWIFT:
            if argv[-1] == "--show-bin-path":
                return subprocess.CompletedProcess(argv, 0, stdout=str(self.bin).encode() + b"\n")
            self.bin.mkdir(exist_ok=True)
            (self.bin / runtime.PRODUCT).write_bytes(self.helper)
            return subprocess.CompletedProcess(argv, 0, stdout=None)
        if argv[0] == runtime.CODESIGN and argv[1] == "--force":
            target = Path(argv[-1])
            plist = Path(argv[argv.index("--entitlements") + 1]).read_bytes()
            entitlements = self.signed_entitlements if self.signed_entitlements is not None else plist
            hardened = "--options" in argv and argv[argv.index("--options") + 1] == "runtime"
            if self.hardened is not None:
                hardened = self.hardened
            identifier = argv[argv.index("--identifier") + 1].encode()
            target.write_bytes(signed(target.read_bytes(), identifier, b"adhoc", hardened, entitlements))
            return subprocess.CompletedProcess(argv, 0, stdout=None)
        if argv[:2] == ["/usr/bin/env", "-i"] and argv[3:] == ["--version"]:
            return subprocess.CompletedProcess(argv, 0, stdout=self.git_version)
        if argv[0] == runtime.OTOOL and argv[1] == "-L":
            report = argv[2] + ":\n" + self.dependencies.get(argv[2], LIBSYSTEM)
            return subprocess.CompletedProcess(argv, 0, stdout=report.encode())
        if argv[:3] == [runtime.CODESIGN, "--verify", "--strict"] and argv[3].startswith("-R="):
            # Only a Developer ID signature of Codewire's team, naming the
            # helper's identifier, satisfies the release requirement.
            fields = Path(argv[-1]).read_bytes().split(SIGNATURE)
            satisfied = (argv[3] == "-R=" + runtime.DEVELOPER_ID_REQUIREMENT and len(fields) == 5
                         and fields[2] == runtime.HELPER_IDENTIFIER.encode()
                         and fields[3].split(b":")[:2] == [b"developer-id", runtime.HELPER_TEAM.encode()])
            return subprocess.CompletedProcess(argv, 0 if satisfied else 3, stdout=None)
        if argv[0] == runtime.CODESIGN and argv[1] == "--verify":
            return subprocess.CompletedProcess(argv, 1 if argv[-1] in self.unsigned else 0, stdout=None)
        if argv[0] == runtime.CODESIGN and argv[1] == "-d":
            data = Path(argv[-1]).read_bytes()
            if SIGNATURE not in data:
                return subprocess.CompletedProcess(argv, 1, stdout=b"")
            _, flags, identifier, authority, entitlements = data.split(SIGNATURE, 4)
            if "--verbose=4" in argv:
                report = (b"Executable=%s\nIdentifier=%s\nFormat=Mach-O thin (arm64)\n"
                          b"CodeDirectory v=20500 size=1 flags=%s hashes=1+0 location=embedded\n"
                          % (argv[-1].encode(), identifier, flags))
                if authority.startswith(b"developer-id:"):
                    team = authority.split(b":")[1]
                    report += b"Authority=Developer ID Application: Synthetic (%s)\n" % team
                    if authority.endswith(b":timestamp"):
                        report += b"Timestamp=Oct 15, 2026 at 10:00:00 AM\n"
                    report += b"TeamIdentifier=%s\n" % team
                else:
                    report += b"Signature=adhoc\nTeamIdentifier=not set\n"
                return subprocess.CompletedProcess(argv, 0, stdout=report)
            return subprocess.CompletedProcess(argv, 0, stdout=entitlements)
        if argv[:2] == ["git", "-C"] and argv[3:] == ["rev-parse", "HEAD"]:
            return subprocess.CompletedProcess(argv, 0, stdout=REVISION.encode() + b"\n")
        if argv[1:4] == ["setup", "--local", "--from"]:
            release = Path(argv[4])
            self.installed = {str(path.relative_to(release)): path.read_bytes()
                              for path in sorted(release.rglob("*")) if path.is_file()}
            return subprocess.CompletedProcess(argv, self.cw_status, stdout=None)
        raise AssertionError("unexpected command %r" % (argv,))


class PackTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(os.path.realpath(tempfile.mkdtemp(prefix="cw-macos-runtime-test-")))
        self.addCleanup(shutil.rmtree, self.scratch)
        self.inputs = self.scratch / "inputs"
        self.inputs.mkdir()
        self.kernel = self.inputs / "Image"
        self.kernel.write_bytes(kernel_image())
        self.initramfs = self.inputs / "initramfs.cpio"
        self.initramfs.write_bytes(guest_root())
        self.e2fsprogs = self.scratch / "e2fsprogs" / "bundle"
        self.e2fsprogs.mkdir(parents=True)
        for _key, name, _installed in runtime.E2FSPROGS_TOOLS:
            (self.e2fsprogs / name).write_bytes(macho(name.encode()))
        (self.e2fsprogs / runtime.E2FSPROGS_CONFIG[1]).write_bytes(ext4_tool.CONFIG)
        self.git = self.scratch / "git" / "bundle"
        self.git.mkdir(parents=True)
        for _key, name in runtime.GIT_TOOLS:
            (self.git / name).write_bytes(macho(name.encode()))
        self.tools = FakeTools(self.scratch)
        self.release = self.scratch / "release"
        for patch in (
            mock.patch.object(runtime.platform, "system", return_value="Darwin"),
            mock.patch.object(runtime.platform, "machine", return_value="arm64"),
            mock.patch.object(runtime.subprocess, "run", side_effect=self.tools.run),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def main(self, *extra, kernel=None, initramfs=None, e2fsprogs=None, git=None):
        argv = ["--kernel", str(kernel if kernel is not None else self.kernel),
                "--initramfs", str(initramfs if initramfs is not None else self.initramfs),
                "--e2fsprogs", str(e2fsprogs if e2fsprogs is not None else self.e2fsprogs),
                "--git", str(git if git is not None else self.git), *extra]
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = runtime.main(argv)
        return status, stdout.getvalue(), stderr.getvalue()

    def pack(self, *extra, **inputs):
        return self.main("--pack", str(self.release), *extra, **inputs)

    def assert_release(self, files, cw_runtime=None):
        """`files` maps release-relative paths to bytes; returns the document."""
        raw = files[runtime.LOCAL_RUNTIME_DOCUMENT]
        document = json.loads(raw)
        # cw decodes it strictly, so it is canonical: sorted, compact, ASCII.
        self.assertEqual(raw, (json.dumps(document, sort_keys=True, separators=(",", ":"),
                                          ensure_ascii=True) + "\n").encode())
        self.assertEqual(document["schema"], "codewire.cw.local-runtime/v1")
        self.assertEqual(document["source_revision"], REVISION)
        self.assertEqual(list(document["targets"]), ["macos-aarch64"])
        target = document["targets"]["macos-aarch64"]
        lock = target["lock"]
        self.assertEqual(list(lock), ["e2fsprogs", "git", "initramfs", "kernel", "schema_version", "vz_runner"])
        self.assertEqual(lock["schema_version"], 1)
        blobs = {name[len("blobs/sha256/"):]: data for name, data in files.items()
                 if name.startswith("blobs/sha256/")}
        for key, name, _mode in runtime.ARTIFACTS:
            data = blobs[lock[key]["sha256"]]
            self.assertEqual(lock[key], {"path": name, "size": len(data),
                                         "sha256": hashlib.sha256(data).hexdigest(),
                                         "architecture": "aarch64"})
        self.assertEqual(blobs[lock["kernel"]["sha256"]], self.kernel.read_bytes())
        self.assertEqual(blobs[lock["initramfs"]["sha256"]], self.initramfs.read_bytes())
        tools = runtime.E2FSPROGS_TOOLS + (runtime.E2FSPROGS_CONFIG,)
        self.assertEqual(list(lock["e2fsprogs"]), sorted(key for key, _name, _installed in tools))
        for key, name, installed in tools:
            data = (self.e2fsprogs / name).read_bytes()
            self.assertEqual(lock["e2fsprogs"][key], {"path": installed, "size": len(data),
                                                      "sha256": hashlib.sha256(data).hexdigest(),
                                                      "architecture": "aarch64"})
            self.assertEqual(blobs[lock["e2fsprogs"][key]["sha256"]], data)
        self.assertEqual(list(lock["git"]), sorted(key for key, _name in runtime.GIT_TOOLS))
        for key, name in runtime.GIT_TOOLS:
            data = (self.git / name).read_bytes()
            self.assertEqual(lock["git"][key], {"path": name, "size": len(data),
                                                "sha256": hashlib.sha256(data).hexdigest(),
                                                "architecture": "aarch64"})
            self.assertEqual(blobs[lock["git"][key]["sha256"]], data)
        helper = blobs[lock["vz_runner"]["sha256"]]
        self.assertTrue(helper.startswith(self.tools.helper))
        self.assertTrue(helper.endswith(runtime.ENTITLEMENTS.read_bytes()))
        if cw_runtime is None:
            self.assertNotIn("cw_runtime", target)
            self.assertEqual(len(blobs), 3 + len(tools) + len(runtime.GIT_TOOLS))
        else:
            for name, key in ((runtime.CW_RUNTIME_LOCK, "lock"), (runtime.CW_RUNTIME_PACK, "pack")):
                data = (cw_runtime / name).read_bytes()
                self.assertEqual(target["cw_runtime"][key], {"sha256": hashlib.sha256(data).hexdigest(),
                                                             "size": len(data)})
                self.assertEqual(blobs[target["cw_runtime"][key]["sha256"]], data)
        return document

    def snapshot(self):
        return {str(path.relative_to(self.release)): path.read_bytes()
                for path in sorted(self.release.rglob("*")) if path.is_file()}

    def test_packs_the_signed_helper_kernel_and_guest_root(self):
        status, stdout, stderr = self.pack()
        self.assertEqual(status, 0, stderr)
        self.assert_release(self.snapshot())
        self.assertEqual(stat.S_IMODE(self.release.stat().st_mode), 0o700)
        package = str(runtime.PACKAGE)
        # Only read-only inspection of the e2fsprogs bundle precedes the
        # revision, which is resolved before anything is built.
        inspections = [call for call in self.tools.calls
                       if call[0] == runtime.OTOOL or call[:2] == [runtime.CODESIGN, "--verify"]
                       or call[:2] == ["/usr/bin/env", "-i"]]
        self.assertEqual(len(inspections), 2 * len(runtime.E2FSPROGS_TOOLS) + 2 * len(runtime.GIT_TOOLS) + 1)
        calls = self.tools.calls[len(inspections):]
        self.assertEqual(self.tools.calls[:len(inspections)], inspections)
        self.assertEqual(calls[0], ["git", "-C", str(REPOSITORY), "rev-parse", "HEAD"])
        self.assertEqual(calls[1], ["swift", "build", "-c", "release", "--package-path", package])
        self.assertEqual(calls[2][-1], "--show-bin-path")
        sign = [call for call in self.tools.calls if call[:2] == ["/usr/bin/codesign", "--force"]][0]
        self.assertEqual(sign[:9], ["/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime",
                                    "--identifier", "sh.codewire.vz-runner", "--entitlements"])
        # The development loop's ad hoc helper is never held to the release requirement.
        self.assertFalse([call for call in self.tools.calls if any(arg.startswith("-R=") for arg in call)])
        self.assertEqual(sign[9], str(REPOSITORY / "crates/codewire-local-vmm/macos-vz-runner/developer-entitlements.plist"))
        self.assertIn("packed %s (source %s)" % (self.release, REVISION), stdout)
        self.assertIsNone(self.tools.installed, "--pack must not install")
        # A pack never reuses an existing directory.
        status, _stdout, stderr = self.pack()
        self.assertEqual(status, 1)
        self.assertIn("already exists; pack into a new directory", stderr)

    def live_guest_root(self):
        self.initramfs.write_bytes(guest_root(init=elf() + b"init" + runtime.LIVE_RUNTIME_CAPABILITY_MARKER))

    def test_a_tree_without_git_names_its_revision(self):
        status, _stdout, stderr = self.pack("--source-revision", "d" * 40)
        self.assertEqual(status, 0, stderr)
        document = json.loads((self.release / runtime.LOCAL_RUNTIME_DOCUMENT).read_text())
        self.assertEqual(document["source_revision"], "d" * 40)
        self.assertFalse(any(call[:1] == ["git"] for call in self.tools.calls))
        status, _stdout, stderr = self.main("--pack", str(self.scratch / "other"), "--source-revision", "main")
        self.assertEqual(status, 1)
        self.assertIn("must be a 40-character commit", stderr)
        self.assertFalse((self.scratch / "other").exists())

    def test_installs_through_cw_setup_local(self):
        status, _stdout, stderr = self.main("--replace", "--cw", "/opt/dev/cw")
        self.assertEqual(status, 0, stderr)
        install = [call for call in self.tools.calls if call[1:3] == ["setup", "--local"]]
        self.assertEqual(len(install), 1)
        self.assertEqual(install[0][0], "/opt/dev/cw")
        self.assertEqual(install[0][3], "--from")
        self.assertEqual(install[0][5:], ["--replace"])
        self.assert_release(self.tools.installed)
        self.assertFalse(Path(install[0][4]).exists(), "the packed release is temporary")
        self.tools.cw_status = 1
        status, _stdout, stderr = self.main()
        self.assertEqual(status, 1)
        self.assertIn("command exited 1: cw setup --local --from", stderr)

    def test_packs_a_sealed_arm64_cw_runtime(self):
        self.live_guest_root()
        source = cw_runtime(self.inputs / "runtime")
        status, _stdout, stderr = self.pack("--cw-runtime", str(source))
        self.assertEqual(status, 0, stderr)
        self.assert_release(self.snapshot(), cw_runtime=source)

    def components(self, name="sources", entries=None):
        directory = self.inputs / name
        directory.mkdir()
        entries = entries if entries is not None else [
            {"name": "busybox", "version": "1.37.0", "license": "GPL-2.0-only", "file": "busybox-1.37.0.tar.bz2"},
            {"name": "libpathrs", "version": "0.2.5", "license": "MPL-2.0 OR LGPL-3.0-or-later",
             "file": "libpathrs-0.2.5.tar.xz"}]
        for entry in entries:
            (directory / entry["file"]).write_bytes(("source of %s\n" % entry["name"]).encode())
        (directory / "components.json").write_text(json.dumps(entries))
        return directory

    def test_packs_third_party_sources_as_components(self):
        linux, mac = self.components(), self.components("mac", [
            {"name": "git", "version": "2.56.0", "license": "GPL-2.0-only", "file": "git-2.56.0.tar.xz"}])
        status, _stdout, stderr = self.pack("--components", str(linux), "--components", str(mac))
        self.assertEqual(status, 0, stderr)
        snapshot = self.snapshot()
        document = json.loads(snapshot[runtime.LOCAL_RUNTIME_DOCUMENT])
        components = document["targets"][runtime.TARGET]["components"]
        self.assertEqual([component["name"] for component in components], ["busybox", "git", "libpathrs"])
        for component in components:
            data = ("source of %s\n" % component["name"]).encode()
            self.assertEqual(component["source"], {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
            self.assertEqual(snapshot["blobs/sha256/" + component["source"]["sha256"]], data)
        self.assertEqual(components[2]["license"], "MPL-2.0 OR LGPL-3.0-or-later")

    def test_malformed_components_fail_before_effects(self):
        cases = {
            "unlisted": (lambda d: (d / "components.json").unlink(), "no readable components.json"),
            "twice": (lambda d: (d / "components.json").write_text(json.dumps([
                {"name": "a", "version": "1", "license": "MIT", "file": "x"},
                {"name": "a", "version": "1", "license": "MIT", "file": "x"}])), "listed twice"),
            "outside": (lambda d: (d / "components.json").write_text(json.dumps([
                {"name": "a", "version": "1", "license": "MIT", "file": "../Image"}])), "not a file beside"),
            "extra field": (lambda d: (d / "components.json").write_text(json.dumps([
                {"name": "a", "version": "1", "license": "MIT", "file": "x", "url": "u"}])), "malformed entry"),
        }
        for label, (mutate, message) in cases.items():
            with self.subTest(case=label):
                directory = self.components("case-" + label.replace(" ", "-"))
                (directory / "x").write_bytes(b"x")
                mutate(directory)
                status, _stdout, stderr = self.pack("--components", str(directory))
                self.assertEqual(status, 1)
                self.assertIn(message, stderr)
                self.assertFalse(self.release.exists())

    def test_a_component_the_release_rules_refuse_is_never_packed(self):
        directory = self.components("bad-license", [
            {"name": "busybox", "version": "1.37.0", "license": "GPL;rm", "file": "busybox.tar"}])
        status, _stdout, stderr = self.pack("--components", str(directory))
        self.assertEqual(status, 1)
        self.assertIn("the packed runtime does not verify", stderr)

    def test_invalid_cw_runtime_or_guest_root_fails_before_effects(self):
        self.live_guest_root()
        cases = {
            "x86_64 target": (cw_runtime(self.inputs / "x86", target="x86_64-unknown-linux-musl"), None,
                              "provenance does not bind this image and a aarch64-unknown-linux-musl payload"),
            "x86_64 payload": (cw_runtime(self.inputs / "elf", payload=elf(machine=62) + b"cw"), None,
                               "payload is not a static aarch64 ELF"),
            "corrupted pack": (cw_runtime(self.inputs / "corrupt", corrupt=True), None,
                               "does not match its lock's size and SHA-256"),
            "no live publisher": (cw_runtime(self.inputs / "valid"), guest_root(init=elf() + b"init"),
                                  "has no trusted live cw publisher"),
        }
        (self.inputs / "empty").mkdir()
        cases["missing pack"] = (self.inputs / "empty", None, "cw-runtime.lock.json is missing")
        for label, (source, root, message) in cases.items():
            with self.subTest(label):
                initramfs = None
                if root is not None:
                    initramfs = self.inputs / "old-initramfs.cpio"
                    initramfs.write_bytes(root)
                status, _stdout, stderr = self.pack("--cw-runtime", str(source), initramfs=initramfs)
                self.assertEqual(status, 1)
                self.assertIn(message, stderr)
                self.assertFalse(self.release.exists())
                self.assertEqual(self.tools.calls, [])
        status, _stdout, stderr = self.pack("--cw-runtime", "relative")
        self.assertEqual(status, 1)
        self.assertIn("CW_RUNTIME must be an absolute directory", stderr)
        status, _stdout, stderr = self.main("--pack", "relative")
        self.assertEqual(status, 1)
        self.assertIn("--pack must be an absolute path", stderr)

    def test_an_unpinned_e2fsprogs_bundle_fails_before_effects(self):
        """Only the pinned, libSystem-only, signed arm64 build is shipped."""
        resize = self.e2fsprogs / "resize2fs"
        dumpe2fs = self.e2fsprogs / "dumpe2fs"
        config = self.e2fsprogs / "mke2fs.conf"
        cases = (
            (lambda: resize.unlink(), lambda: resize.write_bytes(macho(b"resize2fs")), "is missing"),
            # A bundle built before dumpe2fs shipped (#4654).
            (lambda: dumpe2fs.unlink(), lambda: dumpe2fs.write_bytes(macho(b"dumpe2fs")), "is missing"),
            (lambda: resize.write_bytes(elf()), lambda: resize.write_bytes(macho(b"resize2fs")),
             "is not a thin arm64 Mach-O executable"),
            (lambda: self.tools.dependencies.update({str(resize): LIBSYSTEM + "\t/opt/homebrew/lib/libintl.8.dylib (x)\n"}),
             lambda: self.tools.dependencies.clear(), "links more than libSystem"),
            (lambda: self.tools.unsigned.add(str(resize)), lambda: self.tools.unsigned.clear(),
             "command exited 1: /usr/bin/codesign --verify --strict"),
            (lambda: config.write_bytes(ext4_tool.CONFIG + b"\n"), lambda: config.write_bytes(ext4_tool.CONFIG),
             "is not the pinned mke2fs configuration"),
        )
        for break_it, restore, message in cases:
            break_it()
            self.tools.calls.clear()
            status, _stdout, stderr = self.pack()
            restore()
            self.assertEqual(status, 1, message)
            self.assertIn(message, stderr)
            self.assertIn("macos-ext4-tool.py", stderr)
            self.assertFalse(any(call[0] == runtime.SWIFT for call in self.tools.calls), message)
            self.assertFalse(self.release.exists(), message)
        status, _stdout, stderr = self.main(e2fsprogs="")
        self.assertEqual(status, 1)
        self.assertIn("E2FSPROGS is required", stderr)
        status, _stdout, _stderr = self.pack()
        self.assertEqual(status, 0)

    def test_an_unpinned_git_bundle_fails_before_effects(self):
        """Only the pinned 2.56.0 build linked to stock system libraries is shipped."""
        helper = self.git / "git-remote-https"
        cases = (
            (lambda: helper.unlink(), lambda: helper.write_bytes(macho(b"git-remote-https")), "is missing"),
            (lambda: helper.write_bytes(elf()), lambda: helper.write_bytes(macho(b"git-remote-https")),
             "is not a thin arm64 Mach-O executable"),
            (lambda: self.tools.dependencies.update(
                {str(helper): LIBSYSTEM + "\t/opt/homebrew/opt/curl/lib/libcurl.4.dylib (x)\n"}),
             lambda: self.tools.dependencies.clear(), "links beyond the stock system libraries"),
            (lambda: self.tools.unsigned.add(str(helper)), lambda: self.tools.unsigned.clear(),
             "command exited 1: /usr/bin/codesign --verify --strict"),
            (lambda: setattr(self.tools, "git_version", b"git version 2.39.5 (Apple Git-154)\n"),
             lambda: setattr(self.tools, "git_version", b"git version 2.56.0\n"), "is not git 2.56.0"),
        )
        for break_it, restore, message in cases:
            break_it()
            self.tools.calls.clear()
            status, _stdout, stderr = self.pack()
            restore()
            self.assertEqual(status, 1, message)
            self.assertIn(message, stderr)
            self.assertIn("macos-git-tool.py", stderr)
            self.assertFalse(any(call[0] == runtime.SWIFT for call in self.tools.calls), message)
            self.assertFalse(self.release.exists(), message)
        status, _stdout, stderr = self.main(git="")
        self.assertEqual(status, 1)
        self.assertIn("GIT is required", stderr)

    def test_missing_or_invalid_inputs_fail_before_effects(self):
        cases = (
            ({"kernel": ""}, "KERNEL is required: make macos-local-runtime KERNEL="),
            ({"initramfs": ""}, "INITRAMFS is required"),
            ({"kernel": "Image"}, "KERNEL must be an absolute path"),
            ({"kernel": self.inputs / "absent"}, "KERNEL does not exist"),
            ({"initramfs": self.inputs}, "INITRAMFS must be a non-empty regular file"),
        )
        for arguments, message in cases:
            with self.subTest(message=message):
                status, _stdout, stderr = self.main(**arguments)
                self.assertEqual(status, 1)
                self.assertIn(message, stderr)
        compressed = self.inputs / "Image.gz"
        compressed.write_bytes(b"\x1f\x8b" + bytes(4094))
        status, _stdout, stderr = self.main(kernel=compressed)
        self.assertIn("not an uncompressed arm64 Linux kernel Image", stderr)
        noncanonical = self.inputs / "extra.cpio"
        noncanonical.write_bytes(guest_root() + bytes(512))
        status, _stdout, stderr = self.main(initramfs=noncanonical)
        self.assertEqual(status, 1)
        self.assertIn("not the exact canonical archive", stderr)
        self.assertIn("--verify-root --target aarch64-unknown-linux-musl", stderr)
        self.assertEqual(self.tools.calls, [])

    def test_wrong_host_fails_before_effects(self):
        with mock.patch.object(runtime.platform, "system", return_value="Linux"), \
                mock.patch.object(runtime.platform, "machine", return_value="x86_64"):
            status, _stdout, stderr = self.main()
        self.assertEqual(status, 1)
        self.assertIn("need an Apple Silicon Mac (this host is Linux x86_64)", stderr)
        self.assertEqual(self.tools.calls, [])

    def test_helper_must_carry_exactly_the_developer_entitlements(self):
        self.tools.signed_entitlements = plistlib.dumps(
            {"com.apple.security.virtualization": True, "com.apple.security.get-task-allow": True})
        status, _stdout, stderr = self.pack()
        self.assertEqual(status, 1)
        self.assertIn("does not carry exactly developer-entitlements.plist", stderr)
        self.assertFalse((self.release / runtime.LOCAL_RUNTIME_DOCUMENT).exists())
        self.assertIsNone(self.tools.installed)

    def test_helper_must_have_the_hardened_runtime(self):
        self.tools.hardened = False
        status, _stdout, stderr = self.pack()
        self.assertEqual(status, 1)
        self.assertIn("does not have the hardened runtime", stderr)
        self.assertFalse((self.release / runtime.LOCAL_RUNTIME_DOCUMENT).exists())
        self.assertIsNone(self.tools.installed)

    def test_packs_a_release_signed_helper_as_is(self):
        helper = developer_id_helper(self.inputs / "codewire-vz-runner")
        status, _stdout, stderr = self.pack("--helper", str(helper))
        self.assertEqual(status, 0, stderr)
        files = self.snapshot()
        lock = json.loads(files[runtime.LOCAL_RUNTIME_DOCUMENT])["targets"]["macos-aarch64"]["lock"]
        self.assertEqual(files["blobs/sha256/" + lock["vz_runner"]["sha256"]], helper.read_bytes())
        # Nothing is built or signed here, and the requirement is checked.
        self.assertFalse([call for call in self.tools.calls
                          if call[0] == runtime.SWIFT or call[:2] == [runtime.CODESIGN, "--force"]])
        self.assertIn([runtime.CODESIGN, "--verify", "--strict", "-R=" + runtime.DEVELOPER_ID_REQUIREMENT,
                       str(self.release / ("." + runtime.PRODUCT))], self.tools.calls)

    def test_packs_an_unsigned_helper_signed_ad_hoc(self):
        helper = self.inputs / "codewire-vz-runner-unsigned"
        helper.write_bytes(macho(b"prebuilt-unsigned"))
        status, _stdout, stderr = self.pack("--unsigned-helper", str(helper))
        self.assertEqual(status, 0, stderr)
        files = self.snapshot()
        lock = json.loads(files[runtime.LOCAL_RUNTIME_DOCUMENT])["targets"]["macos-aarch64"]["lock"]
        self.assertEqual(files["blobs/sha256/" + lock["vz_runner"]["sha256"]],
                         signed(macho(b"prebuilt-unsigned")))
        # Skips swift build, ad-hoc signs the supplied binary, never checks Developer ID.
        self.assertFalse([call for call in self.tools.calls if call[0] == runtime.SWIFT])
        self.assertIn([runtime.CODESIGN, "--force", "--sign", "-", "--options", "runtime",
                       "--identifier", runtime.HELPER_IDENTIFIER, "--entitlements", str(runtime.ENTITLEMENTS),
                       str(self.release / ("." + runtime.PRODUCT))], self.tools.calls)
        self.assertFalse([call for call in self.tools.calls if "-R=" + runtime.DEVELOPER_ID_REQUIREMENT in call])
        # Passing both --helper and --unsigned-helper is refused before effects.
        shutil.rmtree(self.release)
        dev_helper = developer_id_helper(self.inputs / "codewire-vz-runner-dev")
        status, _stdout, stderr = self.pack("--helper", str(dev_helper), "--unsigned-helper", str(helper))
        self.assertEqual(status, 1)
        self.assertIn("pass --helper or --unsigned-helper, not both", stderr)
        self.assertFalse((self.release / runtime.LOCAL_RUNTIME_DOCUMENT).exists())

    def test_a_release_helper_must_be_codewire_s_developer_id_signature(self):
        other = runtime.ENTITLEMENTS.read_bytes().replace(
            b"</dict>", b"  <key>com.apple.security.cs.disable-library-validation</key>\n  <true/>\n</dict>")
        for name, make, message in (
            ("ad hoc", lambda path: path.write_bytes(signed(macho(b"adhoc"))),
             "no Developer ID signature with a secure timestamp"),
            ("another team", lambda path: developer_id_helper(path, team=b"ABCDE12345"),
             "does not satisfy the Developer ID requirement"),
            ("no timestamp", lambda path: developer_id_helper(path, timestamp=False),
             "no Developer ID signature with a secure timestamp"),
            ("another identifier", lambda path: developer_id_helper(path, identifier=b"codewire-vz-runner"),
             "identifier is not sh.codewire.vz-runner"),
            ("more entitlements", lambda path: developer_id_helper(path, entitlements=other),
             "does not carry exactly developer-entitlements.plist"),
            ("no hardened runtime", lambda path: developer_id_helper(path, hardened=False),
             "does not have the hardened runtime"),
        ):
            with self.subTest(name):
                helper = self.inputs / ("helper-" + name.replace(" ", "-"))
                make(helper)
                status, _stdout, stderr = self.pack("--helper", str(helper))
                self.assertEqual(status, 1)
                self.assertIn(message, stderr)
                self.assertFalse((self.release / runtime.LOCAL_RUNTIME_DOCUMENT).exists())
                shutil.rmtree(self.release)

    def test_the_release_requirement_is_one_constant(self):
        # Nothing selects a weaker requirement: no option, no environment, and
        # only check_helper uses it (#1905).
        tree = ast.parse(SOURCE.read_text())
        users = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
                 and any(isinstance(name, ast.Name) and name.id == "DEVELOPER_ID_REQUIREMENT"
                         for name in ast.walk(node))}
        self.assertEqual(users, {"check_helper"})
        self.assertNotIn("environ", SOURCE.read_text())
        self.assertNotIn("getenv", SOURCE.read_text())
        options = re.findall(r'parser\.add_argument\("(--[a-z0-9-]+)"', SOURCE.read_text())
        self.assertEqual(sorted(options), ["--components", "--cw", "--cw-runtime", "--e2fsprogs", "--git",
                                           "--helper", "--initramfs", "--kernel", "--pack", "--replace",
                                           "--source-revision", "--unsigned-helper"])
        self.assertEqual(runtime.DEVELOPER_ID_REQUIREMENT,
                         'anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] '
                         'and certificate leaf[field.1.2.840.113635.100.6.1.13] '
                         'and certificate leaf[subject.OU] = "PXQZM3GLP5" and identifier "sh.codewire.vz-runner"')

    def test_helper_must_be_thin_arm64_macho(self):
        self.tools.helper = b"\xca\xfe\xba\xbe" + bytes(60)
        status, _stdout, stderr = self.pack()
        self.assertEqual(status, 1)
        self.assertIn("not a thin arm64 Mach-O executable", stderr)
        self.assertFalse((self.release / runtime.LOCAL_RUNTIME_DOCUMENT).exists())


class GuestRootTests(unittest.TestCase):
    def check(self, data):
        with tempfile.NamedTemporaryFile() as stream:
            stream.write(data)
            stream.flush()
            runtime.check_initramfs(Path(stream.name))

    def test_admits_only_the_exact_canonical_arm64_root(self):
        self.check(guest_root())
        rejected = {
            "x86_64 init": guest_root(init=elf(machine=62)),
            "dynamic BusyBox": guest_root(busybox=elf(interpreter=True)),
            "x86_64 runc": guest_root(runc=elf(machine=62)),
            "trailing data": guest_root() + bytes(512),
            "probe-only archive": b"070701" + bytes(104),
        }
        for label, data in rejected.items():
            with self.subTest(label):
                with self.assertRaises(runtime.InstallError):
                    self.check(data)

    def test_refuses_an_embedded_cw_runtime(self):
        archive = bytearray(guest_root()[:-512].rstrip(b"\0"))
        trailer = archive.rfind(b"070701")
        entry = bytearray()
        runtime.newc_append(entry, 99, 0o100444, runtime.CW_RUNTIME_PROVENANCE_ENTRY + b"\0", b"{}")
        archive[trailer:trailer] = entry
        with self.assertRaisesRegex(runtime.InstallError, "embeds a cw runtime"):
            self.check(bytes(archive))

    def test_canonical_layout(self):
        archive = guest_root()
        self.assertEqual(len(archive) % 512, 0)
        self.assertEqual(runtime.newc_entry(archive, b"bin/sh"), b"busybox")
        self.assertEqual(runtime.newc_entry(archive, b"init"), elf() + b"init")
        self.assertIsNone(runtime.newc_entry(archive, b"missing"))
        # dev/null is character device 1:3 at inode 2, before /init.
        header = archive[archive.find(b"070701", 1):][:110]
        self.assertEqual(header[6:22], b"00000002000021b6")
        self.assertEqual(header[78:94], b"0000000100000003")


class SourceContractTests(unittest.TestCase):
    """The duplicated admission constants must follow their Rust sources."""

    def read(self, relative):
        return (REPOSITORY / relative).read_text()

    def test_python_3_9_syntax(self):
        ast.parse(SOURCE.read_text(), feature_version=(3, 9))

    def test_guest_root_layout_follows_newc_rs(self):
        source = self.read("crates/codewire-vmm-guest-probe/src/newc.rs")
        constants = dict(re.findall(r"^const (\w+): \w+ = (0o[0-7]+|\d+);$", source, re.MULTILINE))
        for name in ("INIT_MODE", "DIRECTORY_MODE", "SYMLINK_MODE", "NULL_DEVICE_MODE", "ARCHIVE_BLOCK"):
            self.assertEqual(getattr(runtime, name), int(constants[name], 0), name)
        applets = re.search(r"BASIC_BUSYBOX_APPLETS: &\[&str\] = &\[(.*?)\];", source, re.DOTALL)
        self.assertEqual(runtime.BASIC_BUSYBOX_APPLETS, tuple(re.findall(r'"([^"]*)"', applets.group(1))))
        body = source.split("pub fn canonical_guest_root_newc_with_cw(", 1)[1].split("for applet in", 1)[0]
        entries = re.findall(r'append_named_entry\(\s*&mut archive,\s*inode,\s*(\w+),\s*"([^"]+)"', body)
        self.assertEqual(entries, [("DIRECTORY_MODE", "bin"), ("DIRECTORY_MODE", "sbin"),
                                   ("DIRECTORY_MODE", "run"), ("INIT_MODE", "init"),
                                   ("INIT_MODE", "bin/busybox"), ("INIT_MODE", "sbin/runc")])
        self.assertIn('append_named_entry(archive, 1, DIRECTORY_MODE, "dev", &[], 0);', source)
        self.assertIn('append_entry(archive, 2, NULL_DEVICE_MODE, b"dev/null\\0", &[], 0, (1, 3));', source)
        self.assertRegex(source, r'SYMLINK_MODE,\s*&format!\("bin/\{applet\}"\),\s*b"busybox",\s*7,')
        self.assertIn('const TRAILER_NAME: &[u8] = b"TRAILER!!!\\0";', source)
        cw_runtime = self.read("crates/codewire-vmm-guest-probe/src/cw_runtime.rs")
        self.assertIn('CW_RUNTIME_PROVENANCE_ENTRY: &[u8] = b"codewire-cw/provenance.json";', cw_runtime)

    def test_release_directory_follows_the_installer(self):
        installer = self.read("crates/codewire-local-vmm/src/runtime_install.rs")
        document = self.read("crates/codewire-cw-release/src/local_runtime.rs")
        self.assertIn('LOCAL_RUNTIME_SCHEMA: &str = "%s";' % runtime.LOCAL_RUNTIME_SCHEMA, document)
        self.assertIn('LOCAL_RUNTIME_NAME: &str = "%s";' % runtime.LOCAL_RUNTIME_DOCUMENT, document)
        self.assertIn('format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)', installer)
        self.assertEqual(runtime.TARGET, "macos-aarch64")
        self.assertIn('.join("blobs").join("sha256").join(sha256)', installer)
        self.assertIn('CW_RUNTIME_LOCK: &str = "%s";' % runtime.CW_RUNTIME_LOCK, installer)
        self.assertIn('CW_RUNTIME_PACK: &str = "%s";' % runtime.CW_RUNTIME_PACK, installer)

    def test_admission_and_paths_follow_the_runtime(self):
        artifact = self.read("crates/codewire-local-vmm/src/artifact.rs")
        self.assertIn('ArtifactArchitecture::Aarch64 => bytes.len() >= 0x3c && &bytes[0x38..0x3c] == b"ARM\\x64"', artifact)
        self.assertIn("const INITRAMFS_LIMIT: u64 = 512 * 1024 * 1024;", artifact)
        self.assertIn("Self::Aarch64 => 183,", artifact)
        self.assertRegex(artifact, r"pub e2fsprogs: E2fsprogsSpec,(?:\s*///.*)*\s*#\[cfg\(target_os = \"macos\"\)\]"
                                   r"\s*pub git: GitSpec,\s*pub kernel: ArtifactSpec,\s*pub initramfs: ArtifactSpec,")
        self.assertIn("Some(if executable { 0o500 } else { 0o400 })", artifact)
        installer = self.read("crates/codewire-local-vmm/src/runtime_install.rs")
        self.assertIn("const EXECUTABLE_MODE: u32 = 0o500;", installer)
        self.assertIn("const DATA_MODE: u32 = 0o400;", installer)
        darwin = self.read("crates/codewire-local-vmm/src/darwin/mod.rs")
        self.assertIn('swept_command("/usr/bin/codesign"', darwin)
        self.assertRegex(artifact, r"pub vz_runner: ArtifactSpec,(?:\s*///.*)*\s*#\[cfg\(target_os = \"macos\"\)\]"
                                   r"\s*pub e2fsprogs: E2fsprogsSpec,")
        spec = re.search(r"pub struct E2fsprogsSpec \{(.*?)\}", artifact, re.DOTALL).group(1)
        tools = runtime.E2FSPROGS_TOOLS + (runtime.E2FSPROGS_CONFIG,)
        fields = re.findall(r"pub (\w+): (Option<)?ArtifactSpec>?,", spec)
        self.assertEqual([key for key, _optional in fields], [key for key, _name, _installed in tools])
        # Only dumpe2fs, which runtimes packed before #4654 lack, is optional.
        self.assertEqual([key for key, optional in fields if optional], ["dumpe2fs"])
        # cw finds each shipped program by the name it is installed under.
        for key, _name, installed in runtime.E2FSPROGS_TOOLS:
            lookup = "tools.%s.as_ref()?," if key == "dumpe2fs" else "&tools.%s,"
            self.assertIn('"%s" => ' % installed + lookup % key, darwin)
        self.assertEqual(runtime.MKE2FS_CONFIG_SHA256, ext4_tool.CONFIG_SHA256)
        git_spec = re.search(r"pub struct GitSpec \{(.*?)\}", artifact, re.DOTALL).group(1)
        self.assertEqual(re.findall(r"pub (\w+): ArtifactSpec,", git_spec), [key for key, _name in runtime.GIT_TOOLS])
        self.assertIn('("GIT_EXEC_PATH", helpers.clone().into_os_string())', darwin)
        self.assertIn('("GIT_TEMPLATE_DIR", OsString::new())', darwin)
        self.assertEqual(runtime.GIT_LIBRARIES, git_tool.LIBRARIES)
        self.assertEqual(runtime.GIT_VERSION, ("git version %s\n" % git_tool.VERSION).encode())
        self.assertEqual([name for _target, name in git_tool.TARGETS], [name for _key, name in runtime.GIT_TOOLS])
        self.assertEqual([name for _directory, name in ext4_tool.TOOLS],
                         [name for _key, name, _installed in runtime.E2FSPROGS_TOOLS])
        cw_runtime = self.read("crates/codewire-local-vmm/src/cw_runtime.rs")
        self.assertIn('lock.pack.path != Path::new("%s")' % runtime.CW_RUNTIME_PACK, cw_runtime)
        config = self.read("crates/codewire-local-vmm/src/supervisor_config.rs")
        self.assertIn('with_file_name("%s")' % runtime.CW_RUNTIME_LOCK, config)
        probe = self.read("crates/codewire-vmm-guest-probe/src/cw_runtime.rs")
        self.assertIn('CW_RUNTIME_PACK_MAGIC: &[u8; 8] = b"%s";' % runtime.CW_RUNTIME_PACK_MAGIC.decode(), probe)
        self.assertIn('pub const CW_RUNTIME_TARGET: &str = "%s";' % runtime.CW_RUNTIME_TARGET, probe)
        self.assertIn("CW_RUNTIME_MAX_PROVENANCE: usize = 16 * 1024;", probe)
        self.assertIn("CW_RUNTIME_MAX_BYTES: usize = 256 * 1024 * 1024;", probe)
        live = self.read("crates/codewire-vmm-guest-probe/src/cw_runtime_live.rs")
        self.assertIn('LIVE_RUNTIME_CAPABILITY_MARKER: &[u8] = b"%s\\0";'
                      % runtime.LIVE_RUNTIME_CAPABILITY_MARKER[:-1].decode(), live)
        self.assertTrue(runtime.ENTITLEMENTS.is_file())
        self.assertEqual(plistlib.loads(runtime.ENTITLEMENTS.read_bytes()),
                         {"com.apple.security.virtualization": True})


if __name__ == "__main__":
    unittest.main()
