#!/usr/bin/env python3
"""The public POSIX sh installer, run offline against a fake curl.

Every case runs under each available POSIX shell (the system sh, plus dash,
busybox sh and bash --posix when installed). The fake curl serves fixture
objects for https://releases.codewire.sh/, records its arguments and applies
the same size cap and status semantics as curl.
"""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INSTALLER = ROOT / "apps/cli/install.sh"
ORIGIN = "https://releases.codewire.sh/"
VERSION = "v1.2.3"
TARGETS = (
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-musl",
)
TOOLS = ("awk", "cat", "chmod", "find", "grep", "head", "id", "ls", "mkdir", "mktemp", "mv", "rm",
         "sed", "tr", "uname", "wc")

FAKE_CURL = r'''#!PYTHON -I
import json, os, sys
args = sys.argv[1:]
log = os.environ["FAKE_CURL_LOG"]
with open(log, "a") as handle:
    handle.write(json.dumps(args) + "\n")
assert args[0] == "-q", "curl must read no configuration file"
values = {}
flags = set()
url = None
takes = {"--proto", "--proxy", "--noproxy", "--connect-timeout", "--max-time", "--max-filesize",
         "--header", "--output", "--write-out"}
i = 1
while i < len(args):
    if args[i] in takes:
        values[args[i]] = args[i + 1]
        i += 2
    elif args[i].startswith("-"):
        flags.add(args[i])
        i += 1
    else:
        assert url is None
        url = args[i]
        i += 1
assert values["--proto"] == "=https" and values["--proxy"] == "" and values["--noproxy"] == "*"
assert {"--fail", "--tlsv1.2", "--silent", "--show-error"} <= flags and "--location" not in flags
assert values["--header"] == "Accept-Encoding: identity"
assert url.startswith(ORIGIN), url
key = url[len(ORIGIN):]
rules = json.loads(open(os.environ["FAKE_CURL_RULES"]).read())
status = rules.get("status", {}).get(key, 200)
path = os.path.join(os.environ["FAKE_CURL_ROOT"], key)
code = "404"
body = b""
if status != 200:
    code = str(status)
elif os.path.isfile(path):
    code = "200"
    body = open(path, "rb").read()
sys.stdout.write(code)
if int(code) >= 400:
    sys.stderr.write("curl: (22) The requested URL returned error: %s\n" % code)
    sys.exit(22)
if len(body) > int(values["--max-filesize"]):
    sys.stderr.write("curl: (63) Maximum file size exceeded\n")
    sys.exit(63)
with open(values["--output"], "wb") as handle:
    handle.write(body)
'''


# A stand-in release cw: it records its arguments and does what
# `cw install --managed --bin-dir DIR` does to the entry, refusing an ordinary
# file or a link that its store does not manage.
FAKE_CW = r'''#!PYTHON -I
# Test cw for TARGET.
import hashlib, json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_CW_LOG"], "a") as handle:
    handle.write(json.dumps(args) + "\n")
if os.environ.get("FAKE_CW_FAIL"):
    sys.stderr.write("cw: refused by the test\n")
    sys.exit(1)
assert args[:3] == ["install", "--managed", "--bin-dir"] and len(args) == 4, args
entry = os.path.join(args[3], "cw")
data = os.environ.get("XDG_DATA_HOME") or os.path.join(os.environ["HOME"], ".local/share")
versions = os.path.join(data, "codewire/cli/versions") + "/"
if os.path.islink(entry) and not os.readlink(entry).startswith(versions):
    sys.stderr.write("cw: %s is a symbolic link that this store does not manage\n" % entry)
    sys.exit(1)
if os.path.lexists(entry) and not os.path.islink(entry):
    sys.stderr.write("cw: %s is an unmanaged regular file\n" % entry)
    sys.exit(1)
body = open(sys.argv[0], "rb").read()
stored = os.path.join(versions, hashlib.sha256(body).hexdigest(), "cw")
os.makedirs(os.path.dirname(stored), exist_ok=True)
with open(stored, "wb") as handle:
    handle.write(body)
os.chmod(stored, 0o755)
os.symlink(stored, entry + ".new")
os.replace(entry + ".new", entry)
print("Selected the test cw for new invocations of %s" % entry)
'''


def available_shells():
    shells = [["/bin/sh"]]
    for name, argv in (("dash", ["dash"]), ("busybox", ["busybox", "sh"]),
                       ("bash", ["bash", "--posix"])):
        found = shutil.which(name)
        if found:
            shells.append([found] + argv[1:])
    return shells


def executable(target):
    return FAKE_CW.replace("PYTHON", sys.executable).replace("TARGET", target).encode()


class Fixture:
    def __init__(self, base):
        self.base = base
        self.objects = base / "objects"
        self.bin = base / "bin"
        self.bin.mkdir()
        self.log = base / "curl.log"
        self.rules = base / "rules.json"
        self.rules.write_text("{}")
        self.prefix = base / "prefix"
        self.publish(VERSION)
        self.write("cw/v1/channels/stable.json", self.channel(VERSION))
        curl = self.bin / "curl"
        curl.write_text(FAKE_CURL.replace("PYTHON", sys.executable).replace(
            "ORIGIN", repr(ORIGIN)))
        curl.chmod(0o755)

    def write(self, key, data):
        path = self.objects / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def channel(self, tag):
        pointer = {"release": {"key": f"cw/v1/releases/{tag}/release.json", "sha256": "a" * 64,
                               "size": 1},
                   "release_signature": {"key": f"cw/v1/releases/{tag}/release.json.asc",
                                         "sha256": "b" * 64, "size": 1},
                   "release_tag": tag}
        value = {"pointer": pointer, "schema": "codewire.cw.channel/v1",
                 "signature": "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n=AAAA\n-----END PGP SIGNATURE-----\n"}
        return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()

    def publish(self, tag, override=None):
        lines = []
        for target in TARGETS:
            data = executable(target + tag)
            digest = hashlib.sha256(data).hexdigest()
            self.write(f"cw/v1/blobs/sha256/{digest}", data if override is None else override)
            lines.append(f"{digest}  cw-{tag}-{target}\n")
        self.write(f"cw/v1/releases/{tag}/SHA256SUMS", "".join(lines).encode())

    def expected(self, target, tag=VERSION):
        return executable(target + tag)

    def rule(self, **values):
        self.rules.write_text(json.dumps(values))

    def tools(self, omit=(), extra=None):
        """A PATH directory holding only the named stock tools."""
        directory = Path(tempfile.mkdtemp(dir=self.base, prefix="tools."))
        extra = extra or {}
        for name in TOOLS + ("sha256sum",):
            if name in omit or name in extra:
                continue
            found = shutil.which(name)
            if found:
                (directory / name).symlink_to(found)
        if "curl" not in omit:
            (directory / "curl").symlink_to(self.bin / "curl")
        for name, script in extra.items():
            path = directory / name
            assert not path.exists() and not path.is_symlink()
            path.write_text(script)
            path.chmod(0o755)
        return directory

    def run(self, shell, *args, path=None, stdin_script=False, env=None, script=None):
        environment = {
            "PATH": str(path or self.tools()),
            "HOME": str(self.base / "home"),
            "TMPDIR": str(self.base),
            "FAKE_CURL_ROOT": str(self.objects),
            "FAKE_CURL_LOG": str(self.log),
            "FAKE_CURL_RULES": str(self.rules),
            "FAKE_CW_LOG": str(self.base / "cw.log"),
        }
        environment.update(env or {})
        source = script if script is not None else INSTALLER.read_bytes()
        if stdin_script:
            command = shell + ["-s", "--"] + list(args)
            return subprocess.run(command, input=source, env=environment, capture_output=True,
                                  timeout=600, cwd=self.base)
        installer = self.base / "install.sh"
        installer.write_bytes(source)
        return subprocess.run(shell + [str(installer)] + list(args), env=environment,
                              capture_output=True, timeout=600, stdin=subprocess.DEVNULL,
                              cwd=self.base)

    def requests(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def managed_installs(self):
        log = self.base / "cw.log"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    def store(self, home=None):
        return (home or self.base / "home") / ".local/share/codewire/cli/versions"

    def leftovers(self, directory):
        return sorted(p.name for p in Path(directory).iterdir() if p.name.startswith(".cw-install"))


def host_target():
    system, machine = os.uname().sysname, os.uname().machine
    if system == "Darwin":
        return "aarch64-apple-darwin" if machine == "arm64" else "x86_64-apple-darwin"
    return "aarch64-unknown-linux-gnu" if machine in ("aarch64", "arm64") else "x86_64-unknown-linux-musl"


class InstallerTest(unittest.TestCase):
    def setUp(self):
        # The installer refuses any world-writable ancestor such as /tmp, so
        # fixtures live under the checkout's ignored .tmp.
        scratch = ROOT / ".tmp"
        scratch.mkdir(mode=0o755, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="cw-install-test.", dir=scratch)
        base = Path(self.temp.name)
        base.chmod(0o755)
        (base / "home").mkdir()
        self.base = base

    def tearDown(self):
        for path in self.base.rglob("*"):
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o755)
        self.temp.cleanup()

    def each_shell(self):
        """Each available shell with its own fresh fixture."""
        return [(shell, Fixture(Path(tempfile.mkdtemp(dir=self.base, prefix="case."))))
                for shell in available_shells()]

    def assert_rejected(self, result, reason):
        stderr = result.stderr.decode()
        self.assertEqual(result.returncode, 1, stderr)
        self.assertIn("cw install: REJECT ", stderr)
        self.assertIn(reason, stderr)

    def test_stable_and_exact_version_install_the_listed_bytes(self):
        target = host_target()
        for shell, fx in self.each_shell():
            result = fx.run(shell, "--prefix", str(fx.prefix))
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            installed = fx.prefix / "bin/cw"
            self.assertEqual(installed.read_bytes(), fx.expected(target))
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o755)
            # The verified cw installed itself: the entry is its managed link.
            self.assertTrue(installed.is_symlink())
            self.assertTrue(os.readlink(installed).startswith(f"{fx.store()}/"))
            self.assertEqual(fx.managed_installs(),
                             [["install", "--managed", "--bin-dir", str(fx.prefix / "bin")]])
            self.assertEqual(result.stdout.decode().splitlines(), [
                f"==> Installed cw {VERSION} to {installed}",
                f"NOTE: add {fx.prefix / 'bin'} to your PATH",
            ])
            self.assertEqual(fx.leftovers(fx.prefix / "bin"), [])
            keys = [request[-1][len(ORIGIN):] for request in fx.requests()]
            digest = hashlib.sha256(fx.expected(target)).hexdigest()
            self.assertEqual(keys, ["cw/v1/channels/stable.json", f"cw/v1/releases/{VERSION}/SHA256SUMS",
                                    f"cw/v1/blobs/sha256/{digest}"])

            # An exact version selects new bytes through the managed entry;
            # --verbose names them and shows what cw reported.
            fx.publish("v1.2.4")
            result = fx.run(shell, "--version", "v1.2.4", "--prefix", str(fx.prefix), "--verbose",
                            env={"PATH": f"{fx.tools()}:{fx.prefix / 'bin'}"})
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            data = fx.expected(target, "v1.2.4")
            self.assertEqual(installed.read_bytes(), data)
            self.assertTrue(installed.is_symlink())
            self.assertEqual(result.stdout.decode().splitlines(), [
                f"==> Installed cw v1.2.4 to {installed}",
                f"    target={target} sha256={hashlib.sha256(data).hexdigest()} size={len(data)}",
                f"    Selected the test cw for new invocations of {installed}",
            ])
            self.assertEqual(fx.leftovers(fx.prefix / "bin"), [])

    def test_piped_script_and_relative_prefix(self):
        for shell, fx in self.each_shell():
            result = fx.run(shell, "--prefix", "relative", stdin_script=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue((fx.base / "relative/bin/cw").is_file())
            self.assertIn(f"to {fx.base.resolve() / 'relative/bin/cw'}", result.stdout.decode())

    def test_default_directory_is_the_users_local_bin(self):
        for shell, fx in self.each_shell():
            if os.access("/usr/local/bin", os.W_OK):
                self.skipTest("/usr/local/bin is writable here")
            result = fx.run(shell, env={"HOME": str(fx.base / "home")})
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue((fx.base / "home/.local/bin/cw").is_file())

    def test_changed_or_unlisted_bytes_never_replace_the_installed_cw(self):
        for shell, fx in self.each_shell():
            bin_dir = fx.prefix / "bin"
            for directory in (fx.prefix, bin_dir):
                directory.mkdir(mode=0o755)
                directory.chmod(0o755)
            (bin_dir / "cw").write_bytes(b"old cw")
            (bin_dir / "cw").chmod(0o755)
            fx.publish(VERSION, override=b"\x7fELF" + b"tampered" * 16)
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)),
                                 "does not match SHA256SUMS")
            self.assertEqual((bin_dir / "cw").read_bytes(), b"old cw")
            self.assertEqual(fx.leftovers(bin_dir), [])

            sums = f"cw/v1/releases/{VERSION}/SHA256SUMS"
            original = (fx.objects / sums).read_bytes()
            lines = original.decode().splitlines(keepends=True)
            mine = f"cw-{VERSION}-{host_target()}"
            fx.write(sums, "".join(line for line in lines if not line.endswith(f"  {mine}\n")).encode())
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), f"exactly one {mine}")
            fx.write(sums, original + next(line for line in lines if line.endswith(f"  {mine}\n")).encode())
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), f"exactly one {mine}")
            self.assertEqual((bin_dir / "cw").read_bytes(), b"old cw")

    def test_an_earlier_ordinary_cw_becomes_managed_or_is_restored(self):
        target = host_target()
        for shell, fx in self.each_shell():
            bin_dir = fx.prefix / "bin"
            for directory in (fx.prefix, bin_dir):
                directory.mkdir(mode=0o755)
                directory.chmod(0o755)
            installed = bin_dir / "cw"
            installed.write_bytes(b"old cw")
            installed.chmod(0o755)

            # cw refuses: the earlier cw is back, byte for byte, with nothing left over.
            result = fx.run(shell, "--prefix", str(fx.prefix), env={"FAKE_CW_FAIL": "1"})
            self.assert_rejected(result, "could not install itself as a managed installation")
            self.assertIn("cw: refused by the test", result.stderr.decode())
            self.assertFalse(installed.is_symlink())
            self.assertEqual(installed.read_bytes(), b"old cw")
            self.assertEqual(fx.leftovers(bin_dir), [])

            # cw installs itself: the earlier file is replaced by the managed link.
            result = fx.run(shell, "--prefix", str(fx.prefix))
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue(installed.is_symlink())
            self.assertEqual(installed.read_bytes(), fx.expected(target))
            self.assertEqual(fx.leftovers(bin_dir), [])

    def test_channel_must_name_exactly_one_valid_tag(self):
        for shell, fx in self.each_shell():
            for channel in (fx.channel("1.2.3"), fx.channel("v1.2.3;rm"), b"{}\n",
                            fx.channel(VERSION).replace(b'"schema"', b'"release_tag":"v9.9.9","schema"')):
                fx.write("cw/v1/channels/stable.json", channel)
                self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), "one release tag")
            self.assert_rejected(fx.run(shell, "--version", "latest", "--prefix", str(fx.prefix)),
                                 "exact release tag")
            self.assertFalse((fx.prefix / "bin/cw").exists())

    def test_redirect_error_and_oversize_responses_are_refused(self):
        for shell, fx in self.each_shell():
            sums = f"cw/v1/releases/{VERSION}/SHA256SUMS"
            fx.rule(status={sums: 302})
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), "answered HTTP 302")
            fx.rule(status={sums: 404})
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), "could not download")
            fx.rule()
            fx.write(sums, b"0" * 65537)
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), "could not download")
            fx.write(sums, b"")
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), "empty or exceeds")
            self.assertFalse((fx.prefix / "bin/cw").exists())

    def test_unsafe_destinations_are_refused_without_following_them(self):
        for shell, fx in self.each_shell():
            bin_dir = fx.prefix / "bin"
            for directory in (fx.prefix, bin_dir):
                directory.mkdir(mode=0o755)
                directory.chmod(0o755)
            victim = fx.base / "victim"
            victim.write_bytes(b"not cw")
            # A link is cw's to judge: only its own managed entry is accepted.
            (bin_dir / "cw").symlink_to(victim)
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), "symbolic link")
            self.assertEqual(victim.read_bytes(), b"not cw")
            self.assertEqual(os.readlink(bin_dir / "cw"), str(victim))
            self.assertEqual(fx.leftovers(bin_dir), [])
            (bin_dir / "cw").unlink()

            (bin_dir / "cw").mkdir()
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), "owner-controlled regular file")
            (bin_dir / "cw").rmdir()

            (bin_dir / "cw").write_bytes(b"old cw")
            (bin_dir / "cw").chmod(0o755)
            os.link(bin_dir / "cw", fx.base / "second-link")
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix)), "owner-controlled regular file")
            (fx.base / "second-link").unlink()

            bin_dir.chmod(0o777)
            result = fx.run(shell, "--prefix", str(fx.prefix))
            self.assert_rejected(result, "not a directory controlled")
            self.assertIn("group- and world-writable", result.stderr.decode())
            self.assertIn(f"chmod go-w {bin_dir}", result.stderr.decode())
            self.assertIn("--prefix DIR", result.stderr.decode())

            bin_dir.chmod(0o757)
            result = fx.run(shell, "--prefix", str(fx.prefix))
            self.assert_rejected(result, "not a directory controlled")
            self.assertIn("world-writable", result.stderr.decode())
            self.assertIn(f"chmod o-w {bin_dir}", result.stderr.decode())
            self.assertIn("--prefix DIR", result.stderr.decode())

            bin_dir.chmod(0o755)
            self.assertEqual((bin_dir / "cw").read_bytes(), b"old cw")
            self.assertEqual(fx.leftovers(bin_dir), [])

            linked = fx.base / "linked-prefix"
            linked.symlink_to(fx.prefix)
            self.assert_rejected(fx.run(shell, "--prefix", str(linked)), "not a directory controlled")

    def _host_has_verified_upg(self):
        uid = os.geteuid()
        gid = os.getegid()
        if uid == 0 or gid == 0:
            return False
        source = INSTALLER.read_text()
        body = source[:source.rstrip("\n").rfind("\n") + 1]
        probe = body + "\nuid=\"$(id -u)\"\nresolve_private_group\nprintf '%s' \"$upg_gid\"\n"
        result = subprocess.run(["/bin/sh", "-c", probe], capture_output=True, text=True, timeout=60)
        return result.returncode == 0 and result.stdout == str(gid)

    def test_upg_0775_accepted_and_shared_group_or_acl_0775_rejected(self):
        target = host_target()
        has_upg = self._host_has_verified_upg()
        other_gids = [g for g in os.getgroups() if g != os.getegid()]
        real_ls = shutil.which("ls")

        for shell, fx in self.each_shell():
            bin_dir = fx.prefix / "bin"
            for directory in (fx.prefix, bin_dir):
                directory.mkdir(mode=0o755)
                directory.chmod(0o775)

            if has_upg:
                # Real UPG 0775 ancestor + target directory succeeds out of the box.
                result = fx.run(shell, "--prefix", str(fx.prefix))
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual((bin_dir / "cw").read_bytes(), fx.expected(target))

                # Real SELinux dot indicator (no ACL) on UPG 0775 is still accepted.
                ls_selinux = (
                    f"#!/bin/sh\n"
                    f"out=\"$({real_ls} \"$@\")\" || exit $?\n"
                    f"printf '%s\\n' \"$out\" | sed 's/^\\(d.........\\)[.@]* /\\1. /'\n"
                )
                result = fx.run(shell, "--prefix", str(fx.prefix), path=fx.tools(extra={"ls": ls_selinux}))
                self.assertEqual(result.returncode, 0, result.stderr.decode())

                # Extended POSIX ACL ('+') on UPG 0775 is refused (mask may grant write).
                ls_acl = (
                    f"#!/bin/sh\n"
                    f"out=\"$({real_ls} \"$@\")\" || exit $?\n"
                    f"printf '%s\\n' \"$out\" | sed 's/^\\(d.........\\)[.@+]* /\\1+ /'\n"
                )
                result = fx.run(shell, "--prefix", str(fx.prefix), path=fx.tools(extra={"ls": ls_acl}))
                self.assert_rejected(result, "group-writable")
                self.assertIn(f"chmod g-w {fx.prefix}", result.stderr.decode())

                # Real POSIX ACL via setfacl (when supported on the test filesystem).
                setfacl = shutil.which("setfacl")
                if setfacl:
                    acl_dir = fx.base / "acl-prefix"
                    acl_bin = acl_dir / "bin"
                    acl_dir.mkdir(mode=0o755)
                    acl_dir.chmod(0o755)
                    acl_bin.mkdir(mode=0o755)
                    acl_bin.chmod(0o775)
                    applied = subprocess.run(
                        [setfacl, "-m", f"u:{os.geteuid()}:rwx", str(acl_bin)],
                        capture_output=True,
                        timeout=60,
                    )
                    if applied.returncode == 0:
                        result = fx.run(shell, "--prefix", str(acl_dir))
                        self.assert_rejected(result, "group-writable")
                        self.assertIn(f"chmod g-w {acl_bin}", result.stderr.decode())

            # Real shared supplementary group with 0775 is refused with actionable hint.
            if other_gids:
                shared_prefix = fx.base / "shared-prefix"
                shared_bin = shared_prefix / "bin"
                shared_prefix.mkdir(mode=0o755)
                shared_prefix.chmod(0o755)
                shared_bin.mkdir(mode=0o755)
                os.chown(shared_bin, -1, other_gids[0])
                shared_bin.chmod(0o775)
                result = fx.run(shell, "--prefix", str(shared_prefix))
                self.assert_rejected(result, "not a directory controlled")
                self.assertIn("group-writable", result.stderr.decode())
                self.assertIn(f"chmod g-w {shared_bin}", result.stderr.decode())
                self.assertIn("--prefix DIR", result.stderr.decode())

            # Non-matching group name (e.g. 'staff' or 'users') fails closed on 0775.
            real_id = shutil.which("id")
            shared_id = (
                f"#!/bin/sh\n"
                f"if [ \"$1\" = -gn ]; then echo users; else exec {real_id} \"$@\"; fi\n"
            )
            result = fx.run(shell, "--prefix", str(fx.prefix), path=fx.tools(extra={"id": shared_id}))
            self.assert_rejected(result, "group-writable")
            self.assertIn(f"chmod g-w {fx.prefix}", result.stderr.decode())

            # NSS getent reporting an extra group member fails closed on 0775.
            real_user = subprocess.check_output([real_id, "-un"], text=True).strip()
            real_gid = os.getegid()
            getent_shared_mem = (
                f"#!/bin/sh\n"
                f"if [ \"$1\" = passwd ]; then cat /etc/passwd; exit 0; fi\n"
                f"if [ \"$1\" = group ]; then printf '%s:x:%d:%s,otheruser\\n' '{real_user}' {real_gid} '{real_user}'; exit 0; fi\n"
                f"exit 1\n"
            )
            result = fx.run(shell, "--prefix", str(fx.prefix), path=fx.tools(extra={"getent": getent_shared_mem}))
            self.assert_rejected(result, "group-writable")
            self.assertIn(f"chmod g-w {fx.prefix}", result.stderr.decode())

            # NSS getent reporting another user with the same primary GID fails closed on 0775.
            getent_shared_primary = (
                f"#!/bin/sh\n"
                f"if [ \"$1\" = passwd ]; then\n"
                f"  cat /etc/passwd\n"
                f"  printf 'otheruser:x:%d:%d::/tmp:/bin/sh\\n' {os.geteuid() + 1} {real_gid}\n"
                f"  exit 0\n"
                f"fi\n"
                f"if [ \"$1\" = group ]; then cat /etc/group; exit 0; fi\n"
                f"exit 1\n"
            )
            result = fx.run(shell, "--prefix", str(fx.prefix), path=fx.tools(extra={"getent": getent_shared_primary}))
            self.assert_rejected(result, "group-writable")

            # Failing getent fails closed on 0775.
            result = fx.run(shell, "--prefix", str(fx.prefix), path=fx.tools(extra={"getent": "#!/bin/sh\nexit 1\n"}))
            self.assert_rejected(result, "group-writable")

    def test_root_owned_0755_accepted_and_root_owned_0775_rejected(self):
        real_find = shutil.which("find")
        for shell, fx in self.each_shell():
            # Real root-owned 0755 ancestor ('/') is accepted; also simulate a
            # root-owned 0755 vs root-owned 0775 prefix directory without needing root.
            root_prefix = fx.base / "root-owned"
            root_bin = root_prefix / "bin"
            root_prefix.mkdir(mode=0o755)
            root_prefix.chmod(0o755)
            root_bin.mkdir(mode=0o755)
            root_bin.chmod(0o755)

            def make_root_find(mode_octal):
                has_g = "true" if (mode_octal & 0o020) else "false"
                has_o = "true" if (mode_octal & 0o002) else "false"
                return (
                    f"#!/bin/sh\n"
                    f"if [ \"$1\" != '{root_bin}' ]; then exec {real_find} \"$@\"; fi\n"
                    f"shift\n"
                    f"allow_root=false; only_user=false; need_no_g=false; need_no_o=false\n"
                    f"need_g=false; need_o=false; prev=''\n"
                    f"for arg in \"$@\"; do\n"
                    f"  case \"$prev:$arg\" in\n"
                    f"    -user:0) allow_root=true ;;\n"
                    f"    -user:*) only_user=true ;;\n"
                    f"    -perm:-0020) need_g=true ;;\n"
                    f"    -perm:-0002) need_o=true ;;\n"
                    f"  esac\n"
                    f"  if [ \"$prev\" = '!' ] && [ \"$arg\" = '-perm' ]; then prev='!-perm'; continue; fi\n"
                    f"  if [ \"$prev\" = '!-perm' ] && [ \"$arg\" = '-0020' ]; then need_no_g=true; prev=''; continue; fi\n"
                    f"  if [ \"$prev\" = '!-perm' ] && [ \"$arg\" = '-0002' ]; then need_no_o=true; prev=''; continue; fi\n"
                    f"  prev=\"$arg\"\n"
                    f"done\n"
                    f"if [ \"$allow_root\" != true ] && [ \"$only_user\" = true ]; then exit 0; fi\n"
                    f"if [ \"$need_no_g\" = true ] && [ {has_g} = true ]; then exit 0; fi\n"
                    f"if [ \"$need_no_o\" = true ] && [ {has_o} = true ]; then exit 0; fi\n"
                    f"if [ \"$need_g\" = true ] && [ {has_g} != true ]; then exit 0; fi\n"
                    f"if [ \"$need_o\" = true ] && [ {has_o} != true ]; then exit 0; fi\n"
                    f"printf '%s\\n' '{root_bin}'\n"
                )

            result = fx.run(shell, "--prefix", str(root_prefix),
                            path=fx.tools(extra={"find": make_root_find(0o755)}))
            self.assertEqual(result.returncode, 0, result.stderr.decode())

            result = fx.run(shell, "--prefix", str(root_prefix),
                            path=fx.tools(extra={"find": make_root_find(0o775)}))
            self.assert_rejected(result, "not a directory controlled")
            self.assertIn("group-writable", result.stderr.decode())
            self.assertIn(f"chmod g-w {root_bin}", result.stderr.decode())

            # Even when running as uid 0, resolve_private_group stays empty and
            # root-owned 0775 is still refused.
            source = INSTALLER.read_text()
            body = source[:source.rstrip("\n").rfind("\n") + 1]
            root_id = "#!/bin/sh\ncase \"$1\" in -u|-g) echo 0 ;; -un|-gn) echo root ;; esac\n"
            root_env = {"PATH": str(fx.tools(extra={"find": make_root_find(0o775), "id": root_id}))}
            probe = body + f"\nuid=\"$(id -u)\"\nresolve_private_group\ncontrolled '{root_bin}'\n"
            res = subprocess.run(shell + ["-c", probe], env=root_env, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(res.returncode, 0, "root-owned 0775 must be refused even as uid 0")

    def test_passwd_and_group_upg_parsers_fail_closed(self):
        source = INSTALLER.read_text()
        body = source[:source.rstrip("\n").rfind("\n") + 1]
        passwd_cases = (
            ("root:x:0:0::/root:/bin/sh\nuser:x:1000:1000::/home/user:/bin/sh\n", 0),
            ("user:x:1000:1000::/home/user:/bin/sh\ntester:x:1001:1000::/home/tester:/bin/sh\n", 1),
            ("user:x:1000:1000::/home/user:/bin/sh\nuser:x:1001:1001::/home/someone:/bin/sh\n", 1),
            ("user:x:1000:1000::/home/user:/bin/sh\ntester:x:1000:1000::/home/someone:/bin/sh\n", 1),
            ("user:x:1000:1000::/home/user:/bin/sh\n+::::::\n", 1),
            ("user:x:1000:01000::/home/user:/bin/sh\n", 1),
            ("root:x:0:0::/root:/bin/sh\n", 1),
        )
        group_cases = (
            ("root:x:0:\nuser:x:1000:\n", 0),
            ("root:x:0:\nuser:x:1000:user\n", 0),
            ("user:x:1000:tester\n", 1),
            ("user:x:1000:user,tester\n", 1),
            ("user:x:1000:\nuser:x:1000:tester\n", 1),
            ("user:x:1000:\ndevs:x:1000:\n", 1),
            ("user:x:1000:\nuser:x:2000:\n", 1),
            ("user:x:1000:\n+:::\n", 1),
            ("user:x:1000\n", 1),
        )
        for shell in available_shells():
            for data, expected in passwd_cases:
                with self.subTest(shell=shell, passwd=data):
                    script = body + "\npasswd_is_private_group 1000 user 1000\n"
                    res = subprocess.run(shell + ["-c", script], input=data, text=True,
                                         capture_output=True, timeout=60)
                    self.assertEqual(res.returncode, expected, res.stderr)
            for data, expected in group_cases:
                with self.subTest(shell=shell, group=data):
                    script = body + "\ngroup_is_private_group user 1000 user\n"
                    res = subprocess.run(shell + ["-c", script], input=data, text=True,
                                         capture_output=True, timeout=60)
                    self.assertEqual(res.returncode, expected, res.stderr)

    def test_missing_curl_or_hasher_fails_before_any_download(self):
        for shell, fx in self.each_shell():
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix), path=fx.tools(omit=("curl",))),
                                 "curl is required")
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix), path=fx.tools(omit=("sha256sum",))),
                                 "no SHA-256 tool")
            self.assertEqual(fx.requests(), [])

    def test_each_stock_hasher_is_used_when_it_is_the_only_one(self):
        for name in ("shasum", "openssl"):
            found = shutil.which(name)
            if not found:
                continue
            for shell, fx in self.each_shell():
                with self.subTest(hasher=name):
                    tools = fx.tools(omit=("sha256sum",))
                    (tools / name).symlink_to(found)
                    for helper in ("perl",):
                        if name == "shasum" and shutil.which(helper):
                            (tools / helper).symlink_to(shutil.which(helper))
                    result = fx.run(shell, "--prefix", str(fx.prefix), path=tools)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_targets_follow_the_platform_and_rosetta(self):
        cases = (
            ("Darwin", "arm64", "", "aarch64-apple-darwin"),
            ("Darwin", "x86_64", "0", "x86_64-apple-darwin"),
            ("Darwin", "x86_64", "1", "aarch64-apple-darwin"),
            ("Linux", "x86_64", "", "x86_64-unknown-linux-musl"),
            ("Linux", "aarch64", "", "aarch64-unknown-linux-gnu"),
        )
        for shell, fx in self.each_shell():
            for system, machine, translated, target in cases:
                with self.subTest(system=system, machine=machine, translated=translated):
                    uname = f"#!/bin/sh\ncase \"$1\" in -s) echo {system} ;; -m) echo {machine} ;; esac\n"
                    sysctl = (f"#!/bin/sh\necho {translated}\n" if translated
                              else "#!/bin/sh\nexit 1\n")
                    tools = fx.tools(extra={"uname": uname, "sysctl": sysctl})
                    prefix = fx.base / f"prefix-{system}-{machine}-{translated}"
                    result = fx.run(shell, "--prefix", str(prefix), "--verbose", path=tools)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.assertEqual((prefix / "bin/cw").read_bytes(), fx.expected(target))
                    self.assertIn(f"target={target} ", result.stdout.decode())
            uname = "#!/bin/sh\ncase \"$1\" in -s) echo FreeBSD ;; -m) echo amd64 ;; esac\n"
            self.assert_rejected(fx.run(shell, "--prefix", str(fx.prefix),
                                        path=fx.tools(extra={"uname": uname})), "no cw release for FreeBSD")

    def test_a_truncated_script_does_nothing(self):
        source = INSTALLER.read_bytes()
        last = source.rstrip(b"\n").rfind(b"\n") + 1
        self.assertEqual(source[last:], b'main "$@"\n')
        for shell, fx in self.each_shell():
            for end in range(0, last, 97):
                result = fx.run(shell, "--prefix", str(fx.prefix), stdin_script=True, script=source[:end])
                self.assertNotIn(b"Installed", result.stdout)
            self.assertEqual(fx.requests(), [])
            self.assertFalse(fx.prefix.exists())

    def test_arguments_are_closed(self):
        for shell, fx in self.each_shell():
            self.assert_rejected(fx.run(shell, "--prefix"), "--prefix needs a directory")
            self.assert_rejected(fx.run(shell, "--channel", "beta"), "unknown argument --channel")
            result = fx.run(shell, "--help")
            self.assertEqual(result.returncode, 0)
            self.assertIn(b"Usage: install.sh", result.stdout)
            self.assertEqual(fx.requests(), [])

    def test_only_stock_tools_and_the_release_origin_are_used(self):
        text = INSTALLER.read_text()
        self.assertTrue(text.startswith("#!/bin/sh\n"))
        self.assertIn(f"ORIGIN='{ORIGIN}'", text)
        for forbidden in ("python", "gpg", "jq", "perl", "bash", "github.com", "githubusercontent",
                          "--location", "local "):
            self.assertNotIn(forbidden, text.replace("Python", ""), forbidden)


if __name__ == "__main__":
    unittest.main(verbosity=1)
