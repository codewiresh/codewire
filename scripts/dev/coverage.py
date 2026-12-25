#!/usr/bin/env python3
"""Collect test coverage across the Codewire Rust workspace and SDKs.

Measures:
  - Rust workspace (native `rustc -C instrument-coverage` + `llvm-profdata` + `llvm-cov`)
    - Unit & non-DB integration tests by default
    - Postgres database test suites when `--include-db` is passed
  - Go SDK (`libs/sdk-go`, `go test -coverprofile`)
  - TypeScript SDK (`libs/sdk-ts`, Node V8 coverage mapped via Source Map v3)
  - Python SDK (`libs/sdk-python`, Python stdlib `sys.monitoring` / `co_lines()`)

Outputs under `--out` (default `.tmp/coverage`):
  - `summary.json`  machine-readable baseline per component, crate, and SDK file
  - `summary.md`    Markdown summary table (also printed to stdout)
  - `lcov.info`     combined LCOV across all selected components
  - `<component>/`  per-component artifacts (`lcov.info`, optional HTML)
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any


def _load_diff_gate_module() -> Any:
    path = Path(__file__).resolve().with_name("coverage_diff_gate.py")
    spec = importlib.util.spec_from_file_location("coverage_diff_gate", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


diff_gate = _load_diff_gate_module()


RUST_IGNORE_REGEX = (
    r"(/\.cargo/|/rustc/|/target/|/\.tmp/"
    r"|/crates/codewire-workspace-hack/"
    r"|/crates/[^/]+/(tests|benches|examples)/"
    r"|/crates/[^/]+/src/(.*/)?(tests|database_tests)/"
    r"|/crates/[^/]+/src/(.*/)?(tests|[^/]+_tests|test_support|test_helpers|testing)\.rs$"
    r"|/crates/[^/]+/src/bin/[^/]*smoke[^/]*(\.rs|/)"
    r"|/build\.rs$)"
)

GO_PROFILE_LINE_RE = re.compile(
    r"^(?P<file>[^:]+):(?P<start_line>\d+)\.\d+,(?P<end_line>\d+)\.\d+\s+(?P<stmts>\d+)\s+(?P<count>\d+)$"
)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def git_head_sha(root: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--short=12", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else "unknown"


def resolve_cargo_target_dir(root: Path, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    helper = root / "scripts" / "ci" / "verify" / "resolve-cargo-target-dir.sh"
    res = subprocess.run(
        ["bash", str(helper), str(root)],
        capture_output=True,
        text=True,
        check=True,
    )
    return Path(res.stdout.strip()) / "coverage"


def dir_allows_exec(directory: Path) -> bool:
    """Return True if a script created inside directory can be executed."""
    if not directory.is_dir():
        return False
    probe = directory / f".cw-exec-probe-{os.getpid()}"
    try:
        probe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        probe.chmod(0o700)
        res = subprocess.run([str(probe)], capture_output=True, check=False)
        return res.returncode == 0
    except OSError:
        return False
    finally:
        probe.unlink(missing_ok=True)


def ensure_exec_tmpdir(out_dir: Path) -> Path:
    """Return a writable TMPDIR that allows executing test fixture scripts."""
    ambient = Path(os.environ.get("TMPDIR") or "/tmp")
    if dir_allows_exec(ambient):
        return ambient
    fallback = out_dir / "tmp"
    fallback.mkdir(parents=True, exist_ok=True)
    if not dir_allows_exec(fallback):
        raise RuntimeError(f"Neither {ambient} nor {fallback} allows executing test scripts")
    return fallback


def find_llvm_tools() -> tuple[str, str]:
    """Locate llvm-profdata and llvm-cov, preferring rustc's own llvm-tools."""
    sysroot_res = subprocess.run(
        ["rustc", "--print", "sysroot"], capture_output=True, text=True, check=False
    )
    host_res = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=False)
    if sysroot_res.returncode == 0 and host_res.returncode == 0:
        sysroot = Path(sysroot_res.stdout.strip())
        host = ""
        for line in host_res.stdout.splitlines():
            if line.startswith("host:"):
                host = line.split(":", 1)[1].strip()
                break
        if host:
            tool_dir = sysroot / "lib" / "rustlib" / host / "bin"
            profdata = tool_dir / "llvm-profdata"
            cov = tool_dir / "llvm-cov"
            if profdata.is_file() and cov.is_file():
                return str(profdata), str(cov)

    profdata_bin = shutil.which("llvm-profdata")
    cov_bin = shutil.which("llvm-cov")
    if profdata_bin and cov_bin:
        return profdata_bin, cov_bin

    raise RuntimeError(
        "llvm-profdata and llvm-cov are required for Rust coverage. "
        "Install with `rustup component add llvm-tools` or install system LLVM."
    )


def has_llvm_covmap_section(binary_path: Path) -> bool:
    """Return True if an ELF executable contains an __llvm_covmap section."""
    try:
        st = binary_path.stat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111):
        return False
    try:
        with binary_path.open("rb") as fh:
            magic = fh.read(4)
            if magic != b"\x7fELF":
                return False
    except OSError:
        return False

    readelf = shutil.which("readelf")
    if readelf:
        res = subprocess.run(
            [readelf, "-S", "-W", str(binary_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0 and "__llvm_covmap" in res.stdout

    # Fallback when readelf is absent: scan ELF file bytes for the section name.
    try:
        data = binary_path.read_bytes()
        return b"__llvm_covmap\x00" in data
    except OSError:
        return False


def discover_instrumented_binaries(search_roots: list[Path], seed: list[Path]) -> list[Path]:
    """Deduplicate known test binaries and discover any additional instrumented binaries."""
    seen_inodes: set[tuple[int, int]] = set()
    binaries: list[Path] = []

    def maybe_add(path: Path) -> None:
        try:
            resolved = path.resolve()
            st = resolved.stat()
        except OSError:
            return
        key = (st.st_dev, st.st_ino)
        if key in seen_inodes:
            return
        if has_llvm_covmap_section(resolved):
            seen_inodes.add(key)
            binaries.append(resolved)

    for candidate in seed:
        maybe_add(candidate)

    for root in search_roots:
        if not root.is_dir():
            continue
        for sub in ("debug/deps", "ci/deps"):
            deps_dir = root / sub
            if deps_dir.is_dir():
                for entry in sorted(deps_dir.iterdir()):
                    if entry.suffix in (".d", ".rlib", ".rmeta", ".so", ".a", ".o"):
                        continue
                    maybe_add(entry)
        for profile in ("debug", "ci"):
            build_dir = root / profile / "build"
            if not build_dir.is_dir():
                continue
            for out_dir in sorted(build_dir.glob("*/*/out")):
                if not out_dir.is_dir():
                    continue
                for entry in sorted(out_dir.iterdir()):
                    if entry.name.startswith("build_script_"):
                        continue
                    if entry.suffix in (".d", ".rlib", ".rmeta", ".so", ".a", ".o", ".rs", ".bin"):
                        continue
                    maybe_add(entry)

    return binaries


def parse_cargo_test_executables(stdout: str) -> list[Path]:
    executables: list[Path] = []
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        exe = msg.get("executable")
        if exe and msg.get("profile", {}).get("test"):
            executables.append(Path(exe))
    return executables


def workspace_crate_names(root: Path) -> list[str]:
    """Return workspace crate directory names excluding codewire-workspace-hack."""
    res = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version=1"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    meta = json.loads(res.stdout)
    names: list[str] = []
    for pkg in meta.get("packages", []):
        manifest = Path(pkg["manifest_path"])
        try:
            rel = manifest.relative_to(root)
        except ValueError:
            continue
        if len(rel.parts) >= 2 and rel.parts[0] == "crates":
            crate_dir = rel.parts[1]
            if crate_dir != "codewire-workspace-hack":
                names.append(crate_dir)
    return sorted(set(names))


def pct(covered: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return round((covered / total) * 100.0, 2)


def collect_stray_profraws(root: Path, dest_dir: Path) -> int:
    """Move any default_*.profraw files dropped by env_clear() child processes."""
    moved = 0
    candidates = list(root.glob("default_*.profraw"))
    crates_dir = root / "crates"
    if crates_dir.is_dir():
        candidates.extend(crates_dir.glob("*/default_*.profraw"))
    for src in candidates:
        if not src.is_file():
            continue
        target = dest_dir / f"stray-{moved}-{src.name}"
        shutil.move(str(src), str(target))
        moved += 1
    return moved


def resolve_inner_rustc_wrapper(root: Path, env: dict[str, str]) -> str | None:
    """Resolve an inner compiler cache wrapper for third-party dependencies."""
    if env.get("CODEWIRE_LOCAL_RUST_CACHE") == "off":
        return None
    existing = env.get("RUSTC_WRAPPER", "").strip()
    wrapper_script = str((root / "scripts" / "dev" / "coverage-rustc-wrapper.sh").resolve())
    if existing and str(Path(existing).resolve()) != wrapper_script:
        if os.path.isfile(existing) and os.access(existing, os.X_OK):
            return existing
        resolved = shutil.which(existing)
        if resolved:
            return resolved
    if env.get("CODEWIRE_LOCAL_SCCACHE_BIN") and env.get("CODEWIRE_LOCAL_SCCACHE_TMPDIR"):
        local_wrapper = root / "scripts" / "ci" / "verify" / "local-rust-cache-rustc.sh"
        if local_wrapper.is_file() and os.access(local_wrapper, os.X_OK):
            return str(local_wrapper)
    sccache = shutil.which("sccache")
    if sccache:
        return sccache
    return None


def configure_rust_coverage_env(
    root: Path,
    base_env: dict[str, str],
    target_dir: Path,
    exec_tmpdir: Path,
    instrument_deps: bool,
    scoped_crates: list[str] | None,
) -> dict[str, str]:
    """Build environment for Rust coverage, defaulting to workspace-only instrumentation."""
    build_env = base_env.copy()
    build_env["CARGO_TARGET_DIR"] = str(target_dir)
    build_env["CARGO_INCREMENTAL"] = "0"
    build_env["TMPDIR"] = str(exec_tmpdir)
    # Suppress build-script and proc-macro .profraw emission during compilation.
    build_env["LLVM_PROFILE_FILE"] = "/dev/null"
    # Prevent instrumented rustc/llvm tools from stalling on offline debuginfod.
    build_env.pop("DEBUGINFOD_URLS", None)

    if instrument_deps:
        base_rustflags = build_env.get("RUSTFLAGS", "").strip()
        build_env["RUSTFLAGS"] = f"{base_rustflags} -C instrument-coverage".strip()
        build_env.pop("CODEWIRE_COVERAGE_CRATES", None)
        build_env.pop("CODEWIRE_COVERAGE_INNER_RUSTC_WRAPPER", None)
    else:
        wrapper = root / "scripts" / "dev" / "coverage-rustc-wrapper.sh"
        if not wrapper.is_file():
            raise RuntimeError(f"Missing workspace coverage wrapper: {wrapper}")
        inner = resolve_inner_rustc_wrapper(root, base_env)
        build_env["RUSTC_WRAPPER"] = str(wrapper)
        build_env["CODEWIRE_COVERAGE_REPO_ROOT"] = str(root.resolve())
        if inner:
            build_env["CODEWIRE_COVERAGE_INNER_RUSTC_WRAPPER"] = inner
        else:
            build_env.pop("CODEWIRE_COVERAGE_INNER_RUSTC_WRAPPER", None)
        if scoped_crates:
            build_env["CODEWIRE_COVERAGE_CRATES"] = ",".join(sorted(set(scoped_crates)))
        else:
            build_env.pop("CODEWIRE_COVERAGE_CRATES", None)

    return build_env


def run_rust_coverage(
    root: Path,
    out_dir: Path,
    target_dir: Path,
    packages: list[str],
    include_db: bool,
    html: bool,
    keep_profraw: bool,
    no_fail_fast: bool,
    instrument_deps: bool = False,
) -> tuple[dict[str, Any], int]:
    llvm_profdata, llvm_cov = find_llvm_tools()
    rust_out = out_dir / "rust"
    profraw_dir = rust_out / "profraw"
    if profraw_dir.exists():
        shutil.rmtree(profraw_dir)
    profraw_dir.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)

    exec_tmpdir = ensure_exec_tmpdir(out_dir)
    scoped_crates = packages if (packages and not include_db) else None
    build_env = configure_rust_coverage_env(
        root=root,
        base_env=os.environ.copy(),
        target_dir=target_dir,
        exec_tmpdir=exec_tmpdir,
        instrument_deps=instrument_deps,
        scoped_crates=scoped_crates,
    )

    pkg_args: list[str] = []
    if packages:
        for pkg in packages:
            pkg_args.extend(["-p", pkg])
    else:
        pkg_args = ["--workspace"]

    print(f"[coverage/rust] compiling instrumented test binaries in {target_dir} ...", flush=True)
    compile_cmd = [
        "cargo",
        "test",
        "--locked",
        *pkg_args,
        "--lib",
        "--bins",
        "--tests",
        "--no-run",
        "--message-format=json",
    ]
    compile_res = subprocess.run(
        compile_cmd,
        cwd=root,
        env=build_env,
        stdout=subprocess.PIPE,
        text=True,
        check=False,
    )
    if compile_res.returncode != 0:
        raise RuntimeError(f"Rust coverage compilation failed with exit code {compile_res.returncode}")

    seed_binaries = parse_cargo_test_executables(compile_res.stdout)
    print(f"[coverage/rust] compiled {len(seed_binaries)} unit/integration test binaries", flush=True)

    run_env = build_env.copy()
    run_env["LLVM_PROFILE_FILE"] = str(profraw_dir / "rust-unit-%p-%m.profraw")
    run_cmd = ["cargo", "test", "--locked", *pkg_args, "--lib", "--bins", "--tests"]
    if no_fail_fast:
        run_cmd.append("--no-fail-fast")

    print("[coverage/rust] running unit tests ...", flush=True)
    unit_res = subprocess.run(run_cmd, cwd=root, env=run_env, check=False)
    exit_code = unit_res.returncode
    if exit_code != 0 and not no_fail_fast:
        print(f"[coverage/rust] unit tests exited with status {exit_code}", file=sys.stderr)

    db_status: str = "skipped"
    if include_db:
        if packages:
            print(
                "[coverage/rust] note: --include-db runs the full database verification suites",
                flush=True,
            )
        db_env = build_env.copy()
        db_env["CODEWIRE_CARGO_CI_TARGET_DIR"] = str(target_dir)
        db_env["LLVM_PROFILE_FILE"] = str(profraw_dir / "rust-db-%p-%m.profraw")
        print("[coverage/rust] running Postgres database test suites ...", flush=True)
        db_res = subprocess.run(
            ["bash", str(root / "scripts" / "ci" / "verify" / "run-integration-verification.sh"), "database"],
            cwd=root,
            env=db_env,
            check=False,
        )
        if db_res.returncode == 0:
            db_status = "passed"
        else:
            db_status = f"failed (exit {db_res.returncode})"
            if exit_code == 0:
                exit_code = db_res.returncode

    stray_count = collect_stray_profraws(root, profraw_dir)
    if stray_count:
        print(f"[coverage/rust] collected {stray_count} child-process default_*.profraw files", flush=True)

    profraw_files = sorted(profraw_dir.glob("*.profraw"))
    if not profraw_files:
        raise RuntimeError(f"No .profraw files produced under {profraw_dir}")

    profraw_list = rust_out / "profraw.list"
    profraw_list.write_text("\n".join(str(p) for p in profraw_files) + "\n", encoding="utf-8")
    merged_profdata = rust_out / "merged.profdata"

    llvm_env = os.environ.copy()
    llvm_env["DEBUGINFOD_URLS"] = ""

    print(f"[coverage/rust] merging {len(profraw_files)} profile files ...", flush=True)
    subprocess.run(
        [
            llvm_profdata,
            "merge",
            "-sparse",
            "--failure-mode=all",
            f"--input-files={profraw_list}",
            "-o",
            str(merged_profdata),
        ],
        env=llvm_env,
        check=True,
    )

    search_roots = [target_dir] if include_db else []
    binaries = discover_instrumented_binaries(search_roots, seed_binaries)
    if not binaries:
        raise RuntimeError("No instrumented Rust test binaries found for llvm-cov")
    print(f"[coverage/rust] exporting coverage across {len(binaries)} binaries ...", flush=True)

    object_args = [str(binaries[0])]
    for binary in binaries[1:]:
        object_args.extend(["--object", str(binary)])

    source_filter = [str(root / "crates")]
    if packages and not include_db:
        selected_dirs = [str(root / "crates" / pkg) for pkg in packages if (root / "crates" / pkg).is_dir()]
        if selected_dirs:
            source_filter = selected_dirs

    common_cov_args = [
        f"--instr-profile={merged_profdata}",
        f"--ignore-filename-regex={RUST_IGNORE_REGEX}",
        *object_args,
        "--",
        *source_filter,
    ]

    summary_res = subprocess.run(
        [llvm_cov, "export", "--summary-only", *common_cov_args],
        cwd=root,
        env=llvm_env,
        capture_output=True,
        text=True,
        check=True,
    )
    export_data = json.loads(summary_res.stdout)

    lcov_path = rust_out / "lcov.info"
    with lcov_path.open("w", encoding="utf-8") as lcov_fh:
        subprocess.run(
            [llvm_cov, "export", "--format=lcov", *common_cov_args],
            cwd=root,
            env=llvm_env,
            stdout=lcov_fh,
            check=True,
        )

    if html:
        html_dir = rust_out / "html"
        if html_dir.exists():
            shutil.rmtree(html_dir)
        subprocess.run(
            [
                llvm_cov,
                "show",
                "--format=html",
                f"--output-dir={html_dir}",
                "--show-line-counts-or-regions",
                *common_cov_args,
            ],
            cwd=root,
            env=llvm_env,
            check=True,
        )

    if not keep_profraw:
        shutil.rmtree(profraw_dir, ignore_errors=True)
        profraw_list.unlink(missing_ok=True)

    # Aggregate per-crate metrics from llvm-cov summary JSON.
    crates_agg: dict[str, dict[str, int]] = {}
    files_data = export_data.get("data", [{}])[0].get("files", [])
    totals_raw = export_data.get("data", [{}])[0].get("totals", {})

    for entry in files_data:
        filename = Path(entry["filename"])
        try:
            rel = filename.relative_to(root)
        except ValueError:
            rel = filename
        parts = rel.parts
        if len(parts) < 2 or parts[0] != "crates":
            continue
        crate_name = parts[1]
        bucket = crates_agg.setdefault(
            crate_name,
            {
                "files": 0,
                "lines_covered": 0,
                "lines_total": 0,
                "functions_covered": 0,
                "functions_total": 0,
                "regions_covered": 0,
                "regions_total": 0,
            },
        )
        s = entry["summary"]
        bucket["files"] += 1
        bucket["lines_covered"] += s["lines"]["covered"]
        bucket["lines_total"] += s["lines"]["count"]
        bucket["functions_covered"] += s["functions"]["covered"]
        bucket["functions_total"] += s["functions"]["count"]
        bucket["regions_covered"] += s["regions"]["covered"]
        bucket["regions_total"] += s["regions"]["count"]

    pure_prod = diff_gate.compute_pure_prod_from_lcov(lcov_path, root)
    pure_by_crate = pure_prod["components"]

    expected_crates = packages if packages else workspace_crate_names(root)
    crate_rows = []
    for name in sorted(set(expected_crates) | set(crates_agg)):
        bucket = crates_agg.get(name)
        pp = pure_by_crate.get(name, {})
        if bucket is None:
            crate_rows.append(
                {
                    "crate": name,
                    "files": 0,
                    "lines_covered": 0,
                    "lines_total": 0,
                    "line_percent": 0.0,
                    "pure_prod_lines_covered": 0,
                    "pure_prod_lines_total": 0,
                    "pure_prod_line_percent": 0.0,
                    "functions_covered": 0,
                    "functions_total": 0,
                    "function_percent": 0.0,
                    "regions_covered": 0,
                    "regions_total": 0,
                    "region_percent": 0.0,
                }
            )
            continue
        crate_rows.append(
            {
                "crate": name,
                "files": bucket["files"],
                "lines_covered": bucket["lines_covered"],
                "lines_total": bucket["lines_total"],
                "line_percent": pct(bucket["lines_covered"], bucket["lines_total"]),
                "pure_prod_lines_covered": pp.get("prod_covered", bucket["lines_covered"]),
                "pure_prod_lines_total": pp.get("prod_total", bucket["lines_total"]),
                "pure_prod_line_percent": pp.get(
                    "pure_prod_line_percent",
                    pct(bucket["lines_covered"], bucket["lines_total"]),
                ),
                "functions_covered": bucket["functions_covered"],
                "functions_total": bucket["functions_total"],
                "function_percent": pct(bucket["functions_covered"], bucket["functions_total"]),
                "regions_covered": bucket["regions_covered"],
                "regions_total": bucket["regions_total"],
                "region_percent": pct(bucket["regions_covered"], bucket["regions_total"]),
            }
        )

    lines_tot = totals_raw.get("lines", {})
    funcs_tot = totals_raw.get("functions", {})
    regions_tot = totals_raw.get("regions", {})
    pp_tot = pure_prod["totals"]

    summary = {
        "component": "rust",
        "mode": "unit+db" if include_db else "unit",
        "instrumentation": "all-deps" if instrument_deps else "workspace-only",
        "unit_status": "passed" if unit_res.returncode == 0 else f"failed (exit {unit_res.returncode})",
        "db_status": db_status,
        "binaries_measured": len(binaries),
        "lines_covered": lines_tot.get("covered", 0),
        "lines_total": lines_tot.get("count", 0),
        "line_percent": round(float(lines_tot.get("percent", 0.0)), 2),
        "pure_prod_lines_covered": pp_tot["prod_covered"],
        "pure_prod_lines_total": pp_tot["prod_total"],
        "pure_prod_line_percent": pp_tot["pure_prod_line_percent"],
        "inline_test_lines_total": pp_tot["inline_test_total"],
        "inflation_pp": pp_tot["inflation_pp"],
        "functions_covered": funcs_tot.get("covered", 0),
        "functions_total": funcs_tot.get("count", 0),
        "function_percent": round(float(funcs_tot.get("percent", 0.0)), 2),
        "regions_covered": regions_tot.get("covered", 0),
        "regions_total": regions_tot.get("count", 0),
        "region_percent": round(float(regions_tot.get("percent", 0.0)), 2),
        "crates": crate_rows,
    }
    (rust_out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary, exit_code


def parse_go_coverprofile(profile_path: Path, module_prefix: str, repo_subdir: str) -> tuple[dict[str, Any], str]:
    """Parse Go coverprofile into per-file line & statement metrics and LCOV."""
    stmt_by_file: dict[str, list[int]] = {}  # [covered_stmts, total_stmts]
    line_hits_by_file: dict[str, dict[int, int]] = {}

    for raw_line in profile_path.read_text(encoding="utf-8").splitlines():
        if raw_line.startswith("mode:") or not raw_line.strip():
            continue
        match = GO_PROFILE_LINE_RE.match(raw_line.strip())
        if not match:
            continue
        file_id = match.group("file")
        if file_id.startswith(module_prefix + "/"):
            rel_file = f"{repo_subdir}/{file_id[len(module_prefix) + 1:]}"
        else:
            rel_file = file_id
        start_line = int(match.group("start_line"))
        end_line = int(match.group("end_line"))
        stmts = int(match.group("stmts"))
        count = int(match.group("count"))

        bucket = stmt_by_file.setdefault(rel_file, [0, 0])
        bucket[1] += stmts
        if count > 0:
            bucket[0] += stmts

        hits = line_hits_by_file.setdefault(rel_file, {})
        for ln in range(start_line, end_line + 1):
            prev = hits.get(ln, 0)
            hits[ln] = max(prev, count)

    files = []
    lcov_lines: list[str] = []
    total_stmts = 0
    covered_stmts = 0
    total_lines = 0
    covered_lines = 0

    for rel_file in sorted(line_hits_by_file):
        c_stmts, t_stmts = stmt_by_file[rel_file]
        hits = line_hits_by_file[rel_file]
        t_lines = len(hits)
        c_lines = sum(1 for c in hits.values() if c > 0)
        total_stmts += t_stmts
        covered_stmts += c_stmts
        total_lines += t_lines
        covered_lines += c_lines
        files.append(
            {
                "path": rel_file,
                "statements_covered": c_stmts,
                "statements_total": t_stmts,
                "statement_percent": pct(c_stmts, t_stmts),
                "lines_covered": c_lines,
                "lines_total": t_lines,
                "line_percent": pct(c_lines, t_lines),
            }
        )
        lcov_lines.append("TN:")
        lcov_lines.append(f"SF:{rel_file}")
        for ln in sorted(hits):
            lcov_lines.append(f"DA:{ln},{hits[ln]}")
        lcov_lines.append(f"LF:{t_lines}")
        lcov_lines.append(f"LH:{c_lines}")
        lcov_lines.append("end_of_record")

    summary = {
        "component": "sdk-go",
        "statements_covered": covered_stmts,
        "statements_total": total_stmts,
        "statement_percent": pct(covered_stmts, total_stmts),
        "lines_covered": covered_lines,
        "lines_total": total_lines,
        "line_percent": pct(covered_lines, total_lines),
        "files": files,
    }
    return summary, "\n".join(lcov_lines) + ("\n" if lcov_lines else "")


def run_go_coverage(root: Path, out_dir: Path, html: bool) -> tuple[dict[str, Any], int]:
    go_out = out_dir / "go"
    go_out.mkdir(parents=True, exist_ok=True)
    profile = go_out / "coverage.out"
    sdk_dir = root / "libs" / "sdk-go"
    env = os.environ.copy()
    env["GOWORK"] = "off"

    print("[coverage/go] running Go SDK tests with coverage ...", flush=True)
    res = subprocess.run(
        [
            "go",
            "test",
            "-covermode=atomic",
            f"-coverprofile={profile}",
            "./...",
            "-count=1",
            "-timeout",
            "60s",
        ],
        cwd=sdk_dir,
        env=env,
        check=False,
    )
    if not profile.is_file():
        raise RuntimeError(f"Go SDK did not produce {profile} (exit {res.returncode})")

    summary, lcov_text = parse_go_coverprofile(profile, "codewire.sh/sdk-go", "libs/sdk-go")
    summary["status"] = "passed" if res.returncode == 0 else f"failed (exit {res.returncode})"
    (go_out / "lcov.info").write_text(lcov_text, encoding="utf-8")
    (go_out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if html:
        subprocess.run(
            ["go", "tool", "cover", f"-html={profile}", "-o", str(go_out / "coverage.html")],
            cwd=sdk_dir,
            env=env,
            check=True,
        )

    return summary, res.returncode


def run_ts_coverage(root: Path, out_dir: Path) -> tuple[dict[str, Any], int]:
    ts_out = out_dir / "ts"
    ts_out.mkdir(parents=True, exist_ok=True)
    sdk_dir = root / "libs" / "sdk-ts"
    if not (sdk_dir / "node_modules").is_dir():
        print("[coverage/ts] installing libs/sdk-ts dependencies ...", flush=True)
        subprocess.run(
            ["npm", "ci", "--silent", "--install-links", "--ignore-scripts"],
            cwd=sdk_dir,
            check=True,
        )

    print("[coverage/ts] running TypeScript SDK tests with V8 coverage ...", flush=True)
    res = subprocess.run(
        ["node", str(root / "scripts" / "dev" / "coverage-sdk-ts.mjs"), str(ts_out)],
        cwd=root,
        check=False,
    )
    summary_path = ts_out / "summary.json"
    if not summary_path.is_file():
        raise RuntimeError(f"TypeScript SDK coverage did not produce {summary_path} (exit {res.returncode})")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["status"] = "passed" if res.returncode == 0 else f"failed (exit {res.returncode})"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary, res.returncode


def ensure_python_sdk_venv(root: Path) -> Path:
    sdk_dir = root / "libs" / "sdk-python"
    for candidate in (sdk_dir / ".venv" / "bin" / "python", root / ".venv-sdk" / "bin" / "python"):
        if candidate.is_file():
            check = subprocess.run(
                [str(candidate), "-c", "import connectrpc, httpx, google.protobuf"],
                capture_output=True,
                check=False,
            )
            if check.returncode == 0:
                return candidate

    venv_dir = sdk_dir / ".venv"
    print(f"[coverage/python] creating SDK virtualenv in {venv_dir} ...", flush=True)
    subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
    pip = venv_dir / "bin" / "pip"
    subprocess.run(
        [str(pip), "install", "--require-hashes", "-r", str(sdk_dir / "requirements.lock"), "-q"],
        check=True,
    )
    return venv_dir / "bin" / "python"


def run_python_coverage(root: Path, out_dir: Path) -> tuple[dict[str, Any], int]:
    py_out = out_dir / "python"
    py_out.mkdir(parents=True, exist_ok=True)
    py_bin = ensure_python_sdk_venv(root)

    print("[coverage/python] running Python SDK tests with line coverage ...", flush=True)
    res = subprocess.run(
        [
            str(py_bin),
            "-B",
            str(root / "scripts" / "dev" / "coverage_sdk_python.py"),
            "--out",
            str(py_out),
            "--repo-root",
            str(root),
        ],
        cwd=root,
        check=False,
    )
    summary_path = py_out / "summary.json"
    if not summary_path.is_file():
        raise RuntimeError(f"Python SDK coverage did not produce {summary_path} (exit {res.returncode})")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["status"] = "passed" if res.returncode == 0 else f"failed (exit {res.returncode})"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary, res.returncode


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# Codewire Test Coverage Baseline")
    lines.append("")
    lines.append(
        f"- **Commit:** `{report['commit']}`"
        f" | **Generated:** `{report['generated_at']}`"
        f" | **Rust mode:** `{report['rust_mode']}`"
    )
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Component | Line coverage | Covered / Total | Secondary metric | Status |")
    lines.append("|---|---:|---:|---|---|")

    comps = report["components"]
    if "rust" in comps:
        r = comps["rust"]
        status = r["unit_status"]
        if r["db_status"] != "skipped":
            status = f"unit: {r['unit_status']}, db: {r['db_status']}"
        secondary = f"fn {r['function_percent']:.2f}% / reg {r['region_percent']:.2f}%"
        if "pure_prod_line_percent" in r:
            secondary = f"prod {r['pure_prod_line_percent']:.2f}% / " + secondary
        lines.append(
            f"| Rust workspace | **{r['line_percent']:.2f}%** | "
            f"{r['lines_covered']:,} / {r['lines_total']:,} | "
            f"{secondary} | {status} |"
        )
    if "sdk-go" in comps:
        g = comps["sdk-go"]
        lines.append(
            f"| Go SDK (`libs/sdk-go`) | **{g['line_percent']:.2f}%** | "
            f"{g['lines_covered']:,} / {g['lines_total']:,} | "
            f"stmt {g['statement_percent']:.2f}% ({g['statements_covered']:,}/{g['statements_total']:,}) | {g['status']} |"
        )
    if "sdk-ts" in comps:
        t = comps["sdk-ts"]
        lines.append(
            f"| TypeScript SDK (`libs/sdk-ts`) | **{t['line_percent']:.2f}%** | "
            f"{t['lines_covered']:,} / {t['lines_total']:,} | — | {t['status']} |"
        )
    if "sdk-python" in comps:
        p = comps["sdk-python"]
        lines.append(
            f"| Python SDK (`libs/sdk-python`) | **{p['line_percent']:.2f}%** | "
            f"{p['lines_covered']:,} / {p['lines_total']:,} | — | {p['status']} |"
        )

    if "rust" in comps:
        r = comps["rust"]
        lines.append("")
        lines.append("## Rust Crates (sorted by line coverage)")
        lines.append("")
        lines.append("| Crate | Files | Lines | Line % | Func % | Region % |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for row in sorted(r["crates"], key=lambda item: (item["line_percent"], item["crate"])):
            lines.append(
                f"| `{row['crate']}` | {row['files']} | "
                f"{row['lines_covered']:,} / {row['lines_total']:,} | "
                f"{row['line_percent']:.2f}% | {row['function_percent']:.2f}% | {row['region_percent']:.2f}% |"
            )

    lines.append("")
    lines.append(
        "_Notes: Rust metrics exclude generated protobuf build outputs (`target/`), "
        "`codewire-workspace-hack`, build scripts, and test-only source files (`tests/`, "
        "`*_tests.rs`, `tests.rs`). SDK metrics measure hand-written SDK sources and "
        "exclude generated proto stubs and test files._"
    )
    lines.append("")
    return "\n".join(lines)


def merge_lcov_files(out_dir: Path, component_subdirs: list[str]) -> None:
    combined = out_dir / "lcov.info"
    chunks: list[str] = []
    for sub in component_subdirs:
        path = out_dir / sub / "lcov.info"
        if path.is_file():
            content = path.read_text(encoding="utf-8")
            if content.strip():
                chunks.append(content.rstrip("\n") + "\n")
    combined.write_text("".join(chunks), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect Codewire test coverage baseline.")
    parser.add_argument("--rust", action="store_true", help="Collect Rust workspace coverage")
    parser.add_argument("--go", action="store_true", help="Collect Go SDK coverage")
    parser.add_argument("--ts", action="store_true", help="Collect TypeScript SDK coverage")
    parser.add_argument("--python", action="store_true", help="Collect Python SDK coverage")
    parser.add_argument(
        "--include-db",
        action="store_true",
        help="Also run Postgres database test suites (via run-integration-verification.sh database)",
    )
    parser.add_argument(
        "-p",
        "--package",
        action="append",
        default=[],
        help="Limit Rust unit tests to specific workspace crate(s) (repeatable)",
    )
    parser.add_argument("--html", action="store_true", help="Generate HTML coverage reports (Rust and Go)")
    parser.add_argument("--out", default=".tmp/coverage", help="Output directory (default: .tmp/coverage)")
    parser.add_argument(
        "--target-dir",
        default=None,
        help="Dedicated Cargo target dir for instrumented builds (default: <target>/coverage)",
    )
    parser.add_argument(
        "--keep-profraw",
        action="store_true",
        help="Keep raw .profraw files after merging into merged.profdata",
    )
    parser.add_argument(
        "--no-fail-fast",
        action="store_true",
        help="Continue generating coverage report even if a test suite fails (still exits non-zero)",
    )
    parser.add_argument(
        "--instrument-deps",
        action="store_true",
        help="Instrument third-party dependencies globally via RUSTFLAGS instead of workspace-only RUSTC_WRAPPER",
    )
    parser.add_argument(
        "--changed-since",
        default=None,
        help="Scope measurement strictly to Rust crates and SDKs changed since git ref (e.g. origin/main)",
    )
    parser.add_argument(
        "--diff-gate",
        action="store_true",
        help="Enforce PR diff-coverage floor (>=90%% default) on added/modified production lines since --changed-since",
    )
    parser.add_argument(
        "--ratchet-config",
        default=".config/coverage-ratchet.json",
        help="Path to monotonic ratchet config (default: .config/coverage-ratchet.json)",
    )
    parser.add_argument(
        "--ratchet-check",
        action="store_true",
        help="Fail if any measured crate or SDK drops below its ratchet floor beyond tolerance",
    )
    parser.add_argument(
        "--ratchet-update",
        action="store_true",
        help="Monotonically raise ratchet floors in --ratchet-config from measured coverage",
    )
    args = parser.parse_args()

    root = repo_root()
    out_dir = Path(args.out)
    if not out_dir.is_absolute():
        out_dir = (root / out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    ratchet_path = Path(args.ratchet_config)
    if not ratchet_path.is_absolute():
        ratchet_path = (root / ratchet_path).resolve()
    ratchet_cfg: dict[str, Any] | None = None
    if args.diff_gate or args.ratchet_check or args.ratchet_update:
        ratchet_cfg = diff_gate.load_ratchet_config(ratchet_path)

    base_ref = args.changed_since or ("origin/main" if args.diff_gate else None)
    packages = list(args.package)
    any_selected = args.rust or args.go or args.ts or args.python
    want_rust = args.rust or not any_selected
    want_go = args.go or not any_selected
    want_ts = args.ts or not any_selected
    want_python = args.python or not any_selected

    if base_ref and not any_selected and not packages:
        changed_paths = diff_gate.git_changed_paths(root, base_ref)
        excluded = set((ratchet_cfg or {}).get("excluded_crates", []))
        changed = diff_gate.changed_components_from_paths(changed_paths, excluded_crates=excluded)
        packages = changed["rust_crates"]
        want_rust = bool(packages)
        want_go = "sdk-go" in changed["sdks"]
        want_ts = "sdk-ts" in changed["sdks"]
        want_python = "sdk-python" in changed["sdks"]
        print(
            f"[coverage] changed since {base_ref}: rust={packages or 'none'}, sdks={changed['sdks'] or 'none'}",
            flush=True,
        )

    components: dict[str, Any] = {}
    lcov_subdirs: list[str] = []
    worst_rc = 0

    if want_rust:
        target_dir = resolve_cargo_target_dir(root, args.target_dir)
        rust_summary, rc = run_rust_coverage(
            root=root,
            out_dir=out_dir,
            target_dir=target_dir,
            packages=packages,
            include_db=args.include_db,
            html=args.html,
            keep_profraw=args.keep_profraw,
            no_fail_fast=args.no_fail_fast,
            instrument_deps=args.instrument_deps,
        )
        components["rust"] = rust_summary
        lcov_subdirs.append("rust")
        if rc != 0 and worst_rc == 0:
            worst_rc = rc

    if want_go:
        go_summary, rc = run_go_coverage(root=root, out_dir=out_dir, html=args.html)
        components["sdk-go"] = go_summary
        lcov_subdirs.append("go")
        if rc != 0 and worst_rc == 0:
            worst_rc = rc

    if want_ts:
        ts_summary, rc = run_ts_coverage(root=root, out_dir=out_dir)
        components["sdk-ts"] = ts_summary
        lcov_subdirs.append("ts")
        if rc != 0 and worst_rc == 0:
            worst_rc = rc

    if want_python:
        py_summary, rc = run_python_coverage(root=root, out_dir=out_dir)
        components["sdk-python"] = py_summary
        lcov_subdirs.append("python")
        if rc != 0 and worst_rc == 0:
            worst_rc = rc

    merge_lcov_files(out_dir, lcov_subdirs)

    diff_result: dict[str, Any] | None = None
    ratchet_result: dict[str, Any] | None = None
    ratchet_bumps: list[dict[str, Any]] = []

    if ratchet_cfg is not None:
        combined_lcov = out_dir / "lcov.info"
        measured_percents: dict[str, float] = {}
        if "rust" in components:
            for row in components["rust"]["crates"]:
                if row["pure_prod_lines_total"] > 0:
                    measured_percents[row["crate"]] = row["pure_prod_line_percent"]
        for sdk_key in ("sdk-go", "sdk-ts", "sdk-python"):
            if sdk_key in components:
                measured_percents[sdk_key] = float(components[sdk_key]["line_percent"])

        rust_mode = "unit+db" if args.include_db else "unit"
        if args.diff_gate and base_ref:
            diff_text = diff_gate.git_diff_unified(root, base_ref)
            added = diff_gate.parse_unified_diff_added_lines(diff_text)
            diff_result = diff_gate.evaluate_diff_coverage(
                repo_root=root,
                lcov_path=combined_lcov,
                added_by_file=added,
                min_percent=float(ratchet_cfg.get("pr_diff_min_percent", 90.0)),
                max_ignore_percent=float(ratchet_cfg.get("max_ignore_annotation_percent", 1.0)),
            )
            if not diff_result["passed"] and worst_rc == 0:
                worst_rc = 1

        if args.ratchet_check:
            ratchet_result = diff_gate.check_ratchet(measured_percents, ratchet_cfg, rust_mode=rust_mode)
            if not ratchet_result["passed"] and worst_rc == 0:
                worst_rc = 1

        if args.ratchet_update and worst_rc == 0:
            updated_cfg, ratchet_bumps = diff_gate.update_ratchet(
                measured_percents, ratchet_cfg, rust_mode=rust_mode
            )
            if ratchet_bumps:
                ratchet_path.write_text(json.dumps(updated_cfg, indent=2) + "\n", encoding="utf-8")
                print(
                    f"[coverage] auto-ratcheted {len(ratchet_bumps)} floor(s) in {ratchet_path}",
                    flush=True,
                )

    report = {
        "schema": "codewire.coverage/v1",
        "commit": git_head_sha(root),
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rust_mode": ("unit+db" if args.include_db else "unit") if want_rust else "none",
        "components": components,
        "diff_gate": diff_result,
        "ratchet_check": ratchet_result,
        "ratchet_bumps": ratchet_bumps,
    }
    (out_dir / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    markdown = render_markdown(report)
    if diff_result is not None or ratchet_result is not None:
        markdown = markdown + "\n" + diff_gate.render_gate_markdown(diff_result, ratchet_result)
    (out_dir / "summary.md").write_text(markdown, encoding="utf-8")

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with Path(step_summary).open("a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")

    print("\n" + markdown, flush=True)
    print(f"[coverage] artifacts written to {out_dir}", flush=True)
    return worst_rc


if __name__ == "__main__":
    raise SystemExit(main())
