#!/usr/bin/env python3
"""Unit tests for scripts/ci/verify/check-orchestration-stack-frames.py."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/ci/verify/check-orchestration-stack-frames.py"


def load_module():
    spec = importlib.util.spec_from_file_location("check_orchestration_stack_frames", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MOD = load_module()


class CargoProfileParityTests(unittest.TestCase):
    def test_ci_stack_profile_matches_runtime_codegen_without_stripping(self) -> None:
        cargo_toml = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        profiles = cargo_toml["profile"]
        runtime = profiles["runtime"]
        ci_stack = profiles["ci-stack"]

        self.assertEqual(ci_stack.get("inherits"), "release")
        for key in ("opt-level", "lto", "codegen-units"):
            self.assertEqual(
                ci_stack.get(key),
                runtime.get(key),
                f"[profile.ci-stack].{key} must match [profile.runtime].{key}",
            )
        self.assertIs(ci_stack.get("strip"), False)
        self.assertEqual(MOD.DEFAULT_PROFILE, "ci-stack")


class ParseDisassemblyTests(unittest.TestCase):
    def test_parses_loop_probe_with_remainder(self) -> None:
        disasm = """
000000000448e1e0 <fork_env_poll>:
 448e1e0:\tpush   %rbp
 448e1e1:\tpush   %r15
 448e1ea:\tmov    %rsp,%r11
 448e1ed:\tsub    $0x14000,%r11
 448e1f4:\tsub    $0x1000,%rsp
 448e1fb:\tmovq   $0x0,(%rsp)
 448e203:\tcmp    %r11,%rsp
 448e206:\tjne    448e1f4 <fork_env_poll+0x14>
 448e208:\tsub    $0x268,%rsp
 448e20f:\tmov    %rdi,%r15
""".splitlines()
        result = MOD.parse_disassembly(disasm)
        self.assertEqual(result.functions_scanned, 1)
        rec = result.frames["fork_env_poll"]
        self.assertEqual(rec.size_bytes, 0x14000 + 0x268)
        self.assertEqual(rec.kind, "loop_probe")

    def test_parses_unrolled_inline_probe(self) -> None:
        disasm = """
0000000004477f90 <unrolled_future_poll>:
 4477f90:\tpush   %rbp
 4477f9a:\tsub    $0x1000,%rsp
 4477fa1:\tmovq   $0x0,(%rsp)
 4477fa9:\tsub    $0x1000,%rsp
 4477fb0:\tmovq   $0x0,(%rsp)
 4477fb8:\tsub    $0x1000,%rsp
 4477fbf:\tmovq   $0x0,(%rsp)
 4477fc7:\tsub    $0x7e8,%rsp
 4477fce:\tmov    %rdx,%r15
""".splitlines()
        result = MOD.parse_disassembly(disasm)
        rec = result.frames["unrolled_future_poll"]
        self.assertEqual(rec.size_bytes, 0x3000 + 0x7E8)
        self.assertEqual(rec.kind, "prologue_sum")

    def test_parses_lea_probe_and_probestack_and_direct_sub(self) -> None:
        disasm = """
0000000001000000 <lea_probe_fn>:
 1000000:\tpush   %rbx
 1000001:\tlea    -0x20000(%rsp),%r11
 1000009:\tsub    $0x1000,%rsp
 1000010:\torq    $0x0,(%rsp)
 1000015:\tcmp    %r11,%rsp
 1000018:\tjne    1000009 <lea_probe_fn+0x9>
 100001a:\tsub    $0x100,%rsp
 1000021:\tret

0000000002000000 <probestack_fn>:
 2000000:\tpush   %rbp
 2000001:\tmov    $0x30000,%eax
 2000006:\tcall   100 <__rust_probestack>
 200000b:\tsub    %rax,%rsp
 200000e:\tret

0000000003000000 <direct_sub_fn>:
 3000000:\tsub    $0x1a5e0,%rsp
 3000007:\tret
""".splitlines()
        result = MOD.parse_disassembly(disasm)
        self.assertEqual(result.functions_scanned, 3)
        self.assertEqual(result.frames["lea_probe_fn"].size_bytes, 0x20100)
        self.assertEqual(result.frames["probestack_fn"].size_bytes, 0x30000)
        self.assertEqual(result.frames["direct_sub_fn"].size_bytes, 0x1A5E0)

    def test_ignores_sign_extended_negative_sub_rsp(self) -> None:
        disasm = """
0000000004000000 <fiat_p256_square>:
 4000000:\tsub    $0x80,%rsp
 4000007:\tmov    %rdi,%rax
 400000a:\tsub    $0xffffffffffffff80,%rsp
 4000011:\tret
""".splitlines()
        result = MOD.parse_disassembly(disasm)
        self.assertEqual(result.frames["fiat_p256_square"].size_bytes, 0x80)


class ParallelPartitionTests(unittest.TestCase):
    def test_parse_code_sections(self) -> None:
        headers = """
Sections:
Idx Name          Size      VMA               LMA               File off  Algn
  9 .init         0000001b  0000000000001000  0000000000001000  00001000  2**2
                  CONTENTS, ALLOC, LOAD, READONLY, CODE
 10 .text         00040000  0000000000002000  0000000000002000  00002000  2**4
                  CONTENTS, ALLOC, LOAD, READONLY, CODE
 11 .empty_code   00000000  0000000000042000  0000000000042000  00042000  2**2
                  CONTENTS, ALLOC, LOAD, READONLY, CODE
 12 .rodata       00010000  0000000000050000  0000000000050000  00050000  2**5
                  CONTENTS, ALLOC, LOAD, READONLY, DATA
"""
        self.assertEqual(
            MOD.parse_code_sections(headers),
            [
                (".init", 0x1000, 0x101B),
                (".text", 0x2000, 0x42000),
            ],
        )

    def test_parse_section_function_boundaries_skips_non_func_and_nested(self) -> None:
        symtab = """
SYMBOL TABLE:
0000000000002000 l     F .text\t0000000000000100 fn_a
0000000000002050 l     F .text\t0000000000000020 nested_inside_fn_a
0000000000002080 l       .text\t0000000000000000 local_label
0000000000002100 g     F .text\t0000000000000200 fn_b
0000000000002100 w     F .text\t0000000000000200 fn_b_alias
0000000000002300 g     F .text\t0000000000000100 fn_c
0000000000001000 g     F .init\t0000000000000010 _init
"""
        boundaries = MOD.parse_section_function_boundaries(symtab, ".text", 0x2000, 0x3000)
        self.assertEqual(boundaries, [0x2100, 0x2300])

    def test_partition_address_range_is_contiguous_and_complete(self) -> None:
        boundaries = [0x1200, 0x1500, 0x1900, 0x1C00, 0x1E00]
        ranges = MOD.partition_address_range(0x1000, 0x2000, boundaries, 4)
        self.assertEqual(ranges[0][0], 0x1000)
        self.assertEqual(ranges[-1][1], 0x2000)
        self.assertEqual(len(ranges), 4)
        for prev, nxt in zip(ranges, ranges[1:]):
            self.assertEqual(prev[1], nxt[0])
            self.assertIn(prev[1], boundaries)
            self.assertLess(prev[0], prev[1])

    def test_resolve_worker_count_respects_cpu_share_and_explicit_jobs(self) -> None:
        prev = os.environ.get("CODEWIRE_CI_CPU_SHARE")
        try:
            os.environ["CODEWIRE_CI_CPU_SHARE"] = "6"
            self.assertEqual(MOD.resolve_worker_count(None), 6)
            self.assertEqual(MOD.resolve_worker_count(3), 3)
            os.environ["CODEWIRE_CI_CPU_SHARE"] = "64"
            self.assertEqual(MOD.resolve_worker_count(None), MOD.MAX_AUTO_WORKERS)
            with self.assertRaises(ValueError):
                MOD.resolve_worker_count(0)
        finally:
            if prev is None:
                os.environ.pop("CODEWIRE_CI_CPU_SHARE", None)
            else:
                os.environ["CODEWIRE_CI_CPU_SHARE"] = prev

    def test_merge_scan_results_keeps_largest_frame(self) -> None:
        r1 = MOD.ScanResult(
            functions_scanned=2,
            frames={
                "fn_a": MOD.FrameRecord("fn_a", 128, "prologue_sum"),
                "fn_shared": MOD.FrameRecord("fn_shared", 256, "sub_rsp"),
            },
        )
        r2 = MOD.ScanResult(
            functions_scanned=3,
            frames={
                "fn_shared": MOD.FrameRecord("fn_shared", 512, "loop_probe"),
                "fn_b": MOD.FrameRecord("fn_b", 64, "prologue_sum"),
            },
        )
        merged = MOD.merge_scan_results([r1, r2])
        self.assertEqual(merged.functions_scanned, 5)
        self.assertEqual(merged.frames["fn_a"].size_bytes, 128)
        self.assertEqual(merged.frames["fn_shared"].size_bytes, 512)
        self.assertEqual(merged.frames["fn_b"].size_bytes, 64)


class CliGateTests(unittest.TestCase):
    def _tmpdir(self) -> tempfile.TemporaryDirectory[str]:
        # Workstations may mount /tmp noexec; place temp fixtures with stub
        # executables under an exec-capable directory when TMPDIR is unset.
        base = os.environ.get("TMPDIR")
        if base:
            Path(base).mkdir(parents=True, exist_ok=True)
            return tempfile.TemporaryDirectory(dir=base)
        fallback = ROOT / ".tmp"
        fallback.mkdir(parents=True, exist_ok=True)
        return tempfile.TemporaryDirectory(dir=str(fallback))

    def _run_cli(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_passes_under_ceiling_and_emits_json(self) -> None:
        with self._tmpdir() as tmp:
            disasm = Path(tmp) / "ok.s"
            disasm.write_text(
                "0000000000001000 <small_fn>:\n"
                " 1000:\tsub    $0x10000,%rsp\n"
                " 1007:\tret\n",
                encoding="utf-8",
            )
            proc = self._run_cli(
                "--disassembly-file",
                str(disasm),
                "--max-frame-bytes",
                "131072",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["max_frame_bytes"], 65536)
            self.assertEqual(payload["offenders"], [])

    def test_fails_closed_when_frame_exceeds_ceiling(self) -> None:
        with self._tmpdir() as tmp:
            disasm = Path(tmp) / "huge.s"
            disasm.write_text(
                "0000000000001000 <huge_unboxed_future>:\n"
                " 1000:\tmov    %rsp,%r11\n"
                " 1003:\tsub    $0x110000,%r11\n"
                " 100a:\tsub    $0x1000,%rsp\n"
                " 1011:\tmovq   $0x0,(%rsp)\n"
                " 1019:\tcmp    %r11,%rsp\n"
                " 101c:\tjne    100a <huge_unboxed_future+0xa>\n"
                " 101e:\tsub    $0x200,%rsp\n"
                " 1025:\tret\n",
                encoding="utf-8",
            )
            proc = self._run_cli(
                "--disassembly-file",
                str(disasm),
                "--max-frame-bytes",
                "524288",
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("::error::1 function(s) exceed", proc.stderr)
            self.assertIn("huge_unboxed_future", proc.stderr)

    def test_fails_closed_on_empty_disassembly(self) -> None:
        with self._tmpdir() as tmp:
            disasm = Path(tmp) / "empty.s"
            disasm.write_text("", encoding="utf-8")
            proc = self._run_cli("--disassembly-file", str(disasm))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("parsed no stack frames", proc.stderr)

    def test_fails_closed_on_missing_binary(self) -> None:
        with self._tmpdir() as tmp:
            proc = self._run_cli("--binary", str(Path(tmp) / "does-not-exist"))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("binary not found", proc.stderr)

    def test_fails_closed_on_objdump_error(self) -> None:
        with self._tmpdir() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "codewire-orchestration"
            fake_bin.write_bytes(b"not-an-elf")
            fake_objdump = tmp_path / "fake-objdump"
            fake_objdump.write_text("#!/bin/sh\necho 'bad format' >&2\nexit 1\n", encoding="utf-8")
            fake_objdump.chmod(fake_objdump.stat().st_mode | stat.S_IXUSR)
            proc = self._run_cli("--binary", str(fake_bin), "--objdump", str(fake_objdump))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("failed with exit code 1", proc.stderr)

    def test_build_mode_invokes_cargo_profile_ci_stack_and_scans_output(self) -> None:
        with self._tmpdir() as tmp:
            tmp_path = Path(tmp)
            target_dir = tmp_path / "target"
            cargo_log = tmp_path / "cargo.args"

            fake_cargo = tmp_path / "fake-cargo"
            fake_cargo.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                f"printf '%s\\n' \"$*\" > {str(cargo_log)!r}\n"
                "mkdir -p \"$CARGO_TARGET_DIR/ci-stack\"\n"
                ": > \"$CARGO_TARGET_DIR/ci-stack/codewire-orchestration\"\n",
                encoding="utf-8",
            )
            fake_cargo.chmod(fake_cargo.stat().st_mode | stat.S_IXUSR)

            fake_objdump = tmp_path / "fake-objdump"
            fake_objdump.write_text(
                "#!/bin/sh\n"
                "cat <<'EOF'\n"
                "0000000000001000 <ok_fn>:\n"
                " 1000:\tsub    $0x8000,%rsp\n"
                " 1007:\tret\n"
                "EOF\n",
                encoding="utf-8",
            )
            fake_objdump.chmod(fake_objdump.stat().st_mode | stat.S_IXUSR)

            env = dict(os.environ)
            env["CARGO_TARGET_DIR"] = str(target_dir)
            proc = self._run_cli(
                "--build",
                "--cargo",
                str(fake_cargo),
                "--objdump",
                str(fake_objdump),
                "--max-frame-bytes",
                "65536",
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                cargo_log.read_text(encoding="utf-8").strip(),
                "build --locked --profile ci-stack -p codewire-orchestration --bin codewire-orchestration",
            )

    def test_parallel_scan_matches_serial_scan_on_partitioned_binary(self) -> None:
        with self._tmpdir() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "fake-elf"
            fake_bin.write_bytes(b"ELF")
            fake_objdump = tmp_path / "fake-objdump"
            fake_objdump.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "args = sys.argv[1:]\n"
                "if '-h' in args:\n"
                "    print('Sections:')\n"
                "    print('Idx Name          Size      VMA               LMA               File off  Algn')\n"
                "    print('  0 .init         00000010  0000000000001000  0000000000001000  00001000  2**2')\n"
                "    print('                  CONTENTS, ALLOC, LOAD, READONLY, CODE')\n"
                "    print('  1 .text         00000400  0000000000002000  0000000000002000  00002000  2**4')\n"
                "    print('                  CONTENTS, ALLOC, LOAD, READONLY, CODE')\n"
                "    raise SystemExit(0)\n"
                "if '-t' in args:\n"
                "    print('SYMBOL TABLE:')\n"
                "    print('0000000000002000 g     F .text\\t0000000000000100 fn_1')\n"
                "    print('0000000000002100 g     F .text\\t0000000000000100 fn_2')\n"
                "    print('0000000000002200 g     F .text\\t0000000000000100 fn_3')\n"
                "    print('0000000000002300 g     F .text\\t0000000000000100 fn_4')\n"
                "    raise SystemExit(0)\n"
                "sections = [args[i + 1] for i, a in enumerate(args) if a == '-j']\n"
                "start = 0\n"
                "stop = 1 << 63\n"
                "for a in args:\n"
                "    if a.startswith('--start-address='):\n"
                "        start = int(a.split('=', 1)[1], 16)\n"
                "    elif a.startswith('--stop-address='):\n"
                "        stop = int(a.split('=', 1)[1], 16)\n"
                "funcs = [\n"
                "    ('.init', 0x1000, 'init_fn', 0x40),\n"
                "    ('.text', 0x2000, 'fn_1', 0x1000),\n"
                "    ('.text', 0x2100, 'fn_2', 0x2000),\n"
                "    ('.text', 0x2200, 'fn_3', 0x3000),\n"
                "    ('.text', 0x2300, 'fn_4', 0x4000),\n"
                "]\n"
                "for sec, addr, name, sz in funcs:\n"
                "    if sections and sec not in sections:\n"
                "        continue\n"
                "    if not (start <= addr < stop):\n"
                "        continue\n"
                "    print(f'{addr:016x} <{name}>:')\n"
                "    print(f' {addr:x}:\\tsub    $0x{sz:x},%rsp')\n"
                "    print(f' {addr + 7:x}:\\tret')\n",
                encoding="utf-8",
            )
            fake_objdump.chmod(fake_objdump.stat().st_mode | stat.S_IXUSR)

            serial = MOD.scan_binary(fake_bin, str(fake_objdump), jobs=1)
            parallel = MOD.scan_binary(fake_bin, str(fake_objdump), jobs=4)
            self.assertEqual(parallel, serial)
            self.assertEqual(parallel.functions_scanned, 5)
            self.assertEqual(parallel.frames["init_fn"].size_bytes, 0x40)
            self.assertEqual(parallel.frames["fn_4"].size_bytes, 0x4000)

    def test_parallel_scan_matches_serial_on_real_compiled_elf(self) -> None:
        cc = shutil.which("cc")
        objdump = shutil.which("objdump")
        if not cc or not objdump:
            self.skipTest("cc or objdump unavailable")
        with self._tmpdir() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "sample.c"
            binary = tmp_path / "sample"
            body = [
                "#include <stdint.h>",
                "static volatile uint8_t sink;",
            ]
            for idx in range(24):
                size = 64 * (idx + 1)
                body.append(
                    f"__attribute__((noinline)) int fn_{idx}(int x) {{\n"
                    f"    volatile uint8_t buf[{size}];\n"
                    f"    buf[0] = (uint8_t)x;\n"
                    f"    buf[{size - 1}] = (uint8_t)(x + {idx});\n"
                    f"    sink = buf[0] ^ buf[{size - 1}];\n"
                    f"    return (int)sink;\n"
                    f"}}"
                )
            calls = " + ".join(f"fn_{idx}(argc)" for idx in range(24))
            body.append(f"int main(int argc, char **argv) {{ (void)argv; return {calls}; }}")
            src.write_text("\n".join(body) + "\n", encoding="utf-8")
            proc = subprocess.run([cc, "-O2", "-o", str(binary), str(src)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)

            serial = MOD.scan_binary(binary, objdump, jobs=1)
            parallel = MOD.scan_binary(binary, objdump, jobs=4)
            self.assertGreaterEqual(serial.functions_scanned, 24)
            self.assertEqual(parallel.functions_scanned, serial.functions_scanned)
            self.assertEqual(parallel.frames, serial.frames)


if __name__ == "__main__":
    unittest.main()
