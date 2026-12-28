#!/usr/bin/env python3
"""Verify x86_64 stack frame sizes in the compiled codewire-orchestration binary.

Builds (with --build) or inspects (--binary) the optimized unstripped
`--profile ci` binary (identical codegen to `--profile runtime`: opt-level = 3,
lto = false, codegen-units = 16, strip = false) and fails closed if any single
function's stack frame exceeds `--max-frame-bytes`.

Why this exists:
`cargo test` uses the unoptimized dev profile and does not reflect the LLVM
state-machine stack frame sizes of the shipped runtime binary. Measuring the
actual x86_64 prologues in the linked binary prevents oversized async futures
from overflowing Tokio worker thread stacks in production.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

DEFAULT_MAX_FRAME_BYTES = 512 * 1024  # 512 KiB (current main max ~344 KiB; Tokio default 2 MiB)
DEFAULT_TOP_COUNT = 15
DEFAULT_PACKAGE = "codewire-orchestration"
DEFAULT_BIN = "codewire-orchestration"
DEFAULT_PROFILE = "ci"

# Sign-extended 64-bit negative immediates (e.g. `sub $0xffffffffffffff80,%rsp`,
# which is an x86_64 stack deallocation of +128 bytes) exceed 32-bit signed max.
MAX_POSITIVE_IMM = 0x7FFF_FFFF
PROLOGUE_INSN_LIMIT = 120

FN_RE = re.compile(r"^[0-9a-f]+ <(.+)>:$")
SUB_RSP_RE = re.compile(r"\bsub\s+\$0x([0-9a-f]+),%rsp\b")
MOV_RSP_REG_RE = re.compile(r"\bmov\s+%rsp,(%r[a-z0-9]+)\b")
SUB_REG_RE = re.compile(r"\bsub\s+\$0x([0-9a-f]+),(%r[a-z0-9]+)\b")
LEA_RSP_RE = re.compile(r"\blea\s+-0x([0-9a-f]+)\(%rsp\),(%r[a-z0-9]+)\b")
MOV_IMM_RAX_RE = re.compile(r"\bmov\s+\$0x([0-9a-f]+),%(?:eax|rax)\b")
PROBE_TOUCH_RE = re.compile(
    r"\b(?:movq|movl|orl|orq|testl|testq)\s+\$0x0,\(%rsp\)|\bcmp\s+%r[a-z0-9]+,%rsp|\bjne\b"
)


@dataclass(frozen=True)
class FrameRecord:
    symbol: str
    size_bytes: int
    kind: str


@dataclass(frozen=True)
class ScanResult:
    functions_scanned: int
    frames: dict[str, FrameRecord]


def parse_disassembly(lines: Iterable[str]) -> ScanResult:
    """Parse x86_64 AT&T objdump disassembly lines into per-function max stack frames."""
    cur_fn: str | None = None
    fn_count = 0
    frames: dict[str, FrameRecord] = {}

    in_prologue = False
    prologue_insns = 0
    unrolled_sum = 0
    rsp_alias_reg: str | None = None
    loop_probe_size = 0
    loop_probe_active = False
    prev_mov_rax: int | None = None

    def record(fn: str, size: int, kind: str) -> None:
        if size <= 0 or size > MAX_POSITIVE_IMM:
            return
        prev = frames.get(fn)
        if prev is None or size > prev.size_bytes:
            frames[fn] = FrameRecord(symbol=fn, size_bytes=size, kind=kind)

    for line in lines:
        m = FN_RE.match(line)
        if m:
            if cur_fn is not None and unrolled_sum > 0:
                record(cur_fn, unrolled_sum, "prologue_sum")
            cur_fn = m.group(1)
            fn_count += 1
            in_prologue = True
            prologue_insns = 0
            unrolled_sum = 0
            rsp_alias_reg = None
            loop_probe_size = 0
            loop_probe_active = False
            prev_mov_rax = None
            continue

        if cur_fn is None:
            continue

        if in_prologue:
            prologue_insns += 1
            if prologue_insns > PROLOGUE_INSN_LIMIT:
                if unrolled_sum > 0:
                    record(cur_fn, unrolled_sum, "prologue_sum")
                in_prologue = False
                loop_probe_active = False
                rsp_alias_reg = None

        ms = SUB_RSP_RE.search(line)
        if ms:
            val = int(ms.group(1), 16)
            if val <= MAX_POSITIVE_IMM:
                if loop_probe_active:
                    if val != 0x1000:
                        record(cur_fn, loop_probe_size + val, "loop_probe")
                        loop_probe_active = False
                        loop_probe_size = 0
                elif in_prologue:
                    unrolled_sum += val
                    record(cur_fn, unrolled_sum, "prologue_sum")
                else:
                    record(cur_fn, val, "sub_rsp")
            prev_mov_rax = None
            continue

        if in_prologue:
            mr = MOV_RSP_REG_RE.search(line)
            if mr:
                rsp_alias_reg = mr.group(1)
                prev_mov_rax = None
                continue
            if rsp_alias_reg is not None:
                msr = SUB_REG_RE.search(line)
                if msr and msr.group(2) == rsp_alias_reg:
                    val = int(msr.group(1), 16)
                    if val <= MAX_POSITIVE_IMM:
                        loop_probe_size = val
                        loop_probe_active = True
                        record(cur_fn, val, "loop_probe")
                    rsp_alias_reg = None
                    prev_mov_rax = None
                    continue
            ml = LEA_RSP_RE.search(line)
            if ml:
                val = int(ml.group(1), 16)
                if val <= MAX_POSITIVE_IMM:
                    loop_probe_size = val
                    loop_probe_active = True
                    record(cur_fn, val, "lea_probe")
                prev_mov_rax = None
                continue
            if loop_probe_active and PROBE_TOUCH_RE.search(line):
                prev_mov_rax = None
                continue
            if (
                "\tpush" in line
                or "\tmov    %rsp,%rbp" in line
                or "\tendbr64" in line
                or PROBE_TOUCH_RE.search(line)
            ):
                prev_mov_rax = None
                continue
            if "\t" in line:
                in_prologue = False
                loop_probe_active = False
                rsp_alias_reg = None

        if "__rust_probestack" in line and prev_mov_rax is not None:
            record(cur_fn, prev_mov_rax, "probestack")
            prev_mov_rax = None
            continue

        mm = MOV_IMM_RAX_RE.search(line)
        if mm:
            val = int(mm.group(1), 16)
            prev_mov_rax = val if val <= MAX_POSITIVE_IMM else None
        else:
            prev_mov_rax = None

    if cur_fn is not None and unrolled_sum > 0:
        record(cur_fn, unrolled_sum, "prologue_sum")

    return ScanResult(functions_scanned=fn_count, frames=frames)


def demangle_symbols(symbols: list[str], demangler: str) -> dict[str, str]:
    """Demangle symbols with c++filt if available; fall back to raw names."""
    if not symbols:
        return {}
    resolved = shutil.which(demangler)
    if not resolved:
        return {sym: sym for sym in symbols}
    try:
        proc = subprocess.run(
            [resolved],
            input="\n".join(symbols) + "\n",
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return {sym: sym for sym in symbols}
    lines = proc.stdout.splitlines()
    if len(lines) != len(symbols):
        return {sym: sym for sym in symbols}
    return dict(zip(symbols, lines))


def build_binary(
    repo_root: Path,
    cargo_bin: str,
    profile: str,
    package: str,
    bin_name: str,
) -> Path:
    """Compile the target binary with the requested Cargo profile and return its path."""
    target_dir_env = os.environ.get("CARGO_TARGET_DIR")
    target_dir = Path(target_dir_env) if target_dir_env else repo_root / "target"
    cmd = [
        cargo_bin,
        "build",
        "--locked",
        "--profile",
        profile,
        "-p",
        package,
        "--bin",
        bin_name,
    ]
    print(f"[stack-frames] building: {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=repo_root, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build exited with status {proc.returncode}")
    profile_dir = "debug" if profile == "dev" else profile
    return target_dir / profile_dir / bin_name


def scan_binary(binary_path: Path, objdump_bin: str) -> ScanResult:
    """Disassemble an ELF binary with objdump and parse stack frames."""
    if not binary_path.is_file():
        raise RuntimeError(f"binary not found: {binary_path}")
    resolved_objdump = shutil.which(objdump_bin)
    if not resolved_objdump:
        raise RuntimeError(f"disassembler not found in PATH: {objdump_bin}")

    proc = subprocess.Popen(
        [resolved_objdump, "-d", "--no-show-raw-insn", str(binary_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    assert proc.stdout is not None
    assert proc.stderr is not None
    try:
        result = parse_disassembly(proc.stdout)
    finally:
        proc.stdout.close()
    stderr = proc.stderr.read()
    proc.stderr.close()
    rc = proc.wait()
    if rc != 0:
        detail = stderr.strip().splitlines()[:5]
        raise RuntimeError(
            f"{objdump_bin} failed with exit code {rc}"
            + (f": {'; '.join(detail)}" if detail else "")
        )
    return result


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fail closed if any x86_64 function stack frame exceeds the configured ceiling."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--binary",
        type=Path,
        help="Path to an existing compiled ELF binary to scan.",
    )
    source.add_argument(
        "--build",
        action="store_true",
        help="Build codewire-orchestration with --profile ci before scanning.",
    )
    source.add_argument(
        "--disassembly-file",
        type=Path,
        help="Scan a saved `objdump -d --no-show-raw-insn` output file (for tests).",
    )
    parser.add_argument(
        "--max-frame-bytes",
        type=int,
        default=DEFAULT_MAX_FRAME_BYTES,
        help=f"Maximum allowed single-function stack frame in bytes (default: {DEFAULT_MAX_FRAME_BYTES}).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=DEFAULT_TOP_COUNT,
        help=f"Number of largest frames to display (default: {DEFAULT_TOP_COUNT}).",
    )
    parser.add_argument("--cargo", default="cargo", help="Cargo executable (default: cargo).")
    parser.add_argument("--objdump", default="objdump", help="objdump executable (default: objdump).")
    parser.add_argument(
        "--demangler",
        default="c++filt",
        help="Symbol demangler executable (default: c++filt).",
    )
    parser.add_argument("--profile", default=DEFAULT_PROFILE, help=f"Cargo profile for --build (default: {DEFAULT_PROFILE}).")
    parser.add_argument("--package", default=DEFAULT_PACKAGE, help=f"Cargo package for --build (default: {DEFAULT_PACKAGE}).")
    parser.add_argument("--bin", dest="bin_name", default=DEFAULT_BIN, help=f"Cargo binary for --build (default: {DEFAULT_BIN}).")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.max_frame_bytes <= 0:
        print("::error::--max-frame-bytes must be positive", file=sys.stderr)
        return 2

    started = time.monotonic()
    repo_root = Path(__file__).resolve().parents[3]
    try:
        if args.disassembly_file is not None:
            if not args.disassembly_file.is_file():
                raise RuntimeError(f"disassembly file not found: {args.disassembly_file}")
            with args.disassembly_file.open("r", encoding="utf-8", errors="replace") as handle:
                scan = parse_disassembly(handle)
            source_label = str(args.disassembly_file)
        else:
            binary_path = (
                build_binary(repo_root, args.cargo, args.profile, args.package, args.bin_name)
                if args.build
                else args.binary
            )
            assert binary_path is not None
            scan = scan_binary(binary_path, args.objdump)
            source_label = str(binary_path)
    except RuntimeError as exc:
        print(f"::error::orchestration stack-frame gate failed: {exc}", file=sys.stderr)
        return 2

    if scan.functions_scanned == 0 or not scan.frames:
        print(
            f"::error::orchestration stack-frame gate parsed no stack frames from {source_label} "
            f"(functions={scan.functions_scanned}); refusing to pass unverified binary",
            file=sys.stderr,
        )
        return 2

    ordered = sorted(scan.frames.values(), key=lambda rec: (-rec.size_bytes, rec.symbol))
    offenders = [rec for rec in ordered if rec.size_bytes > args.max_frame_bytes]
    display_records = ordered[: max(args.top, len(offenders))]
    demangled = demangle_symbols([rec.symbol for rec in display_records], args.demangler)
    max_rec = ordered[0]
    elapsed = time.monotonic() - started

    if args.json:
        payload = {
            "source": source_label,
            "functions_scanned": scan.functions_scanned,
            "functions_with_frames": len(scan.frames),
            "max_frame_bytes": max_rec.size_bytes,
            "max_frame_symbol": demangled.get(max_rec.symbol, max_rec.symbol),
            "ceiling_bytes": args.max_frame_bytes,
            "passed": not offenders,
            "offenders": [
                {
                    "symbol": demangled.get(rec.symbol, rec.symbol),
                    "size_bytes": rec.size_bytes,
                    "kind": rec.kind,
                }
                for rec in offenders
            ],
            "top": [
                {
                    "symbol": demangled.get(rec.symbol, rec.symbol),
                    "size_bytes": rec.size_bytes,
                    "kind": rec.kind,
                }
                for rec in ordered[: args.top]
            ],
            "elapsed_seconds": round(elapsed, 2),
        }
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"[stack-frames] scanned {scan.functions_scanned} functions "
            f"({len(scan.frames)} with frames) in {elapsed:.2f}s; "
            f"max={max_rec.size_bytes / 1024:.1f} KiB ({max_rec.size_bytes} B), "
            f"ceiling={args.max_frame_bytes / 1024:.1f} KiB ({args.max_frame_bytes} B)"
        )
        if args.top > 0:
            print(f"[stack-frames] top {min(args.top, len(ordered))} stack frames:")
            for idx, rec in enumerate(ordered[: args.top], 1):
                name = demangled.get(rec.symbol, rec.symbol)
                if len(name) > 120:
                    name = name[:117] + "..."
                print(
                    f"  {idx:2d}. {rec.size_bytes / 1024:7.1f} KiB ({rec.size_bytes:7d} B) "
                    f"[{rec.kind:12s}] {name}"
                )

    if offenders:
        print(
            f"::error::{len(offenders)} function(s) exceed the {args.max_frame_bytes / 1024:.1f} KiB "
            f"({args.max_frame_bytes} B) stack-frame ceiling in {source_label} "
            f"(largest: {max_rec.size_bytes / 1024:.1f} KiB in "
            f"{demangled.get(max_rec.symbol, max_rec.symbol)})",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
