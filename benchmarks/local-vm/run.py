#!/usr/bin/env python3
"""Reproducible local microVM benchmark harness for Codewire (`cw --local`)
with optional Docker Sandbox (`sbx`) comparison and Bencher Metric Format (BMF) export.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

METRIC_SPECS = {
    "cold_create_ready": ("ms", True),
    "cold_create_to_exec": ("ms", True),
    "resume_to_exec": ("ms", True),
    "stop": ("ms", True),
    "destroy_running": ("ms", True),
    "exec_true": ("ms", True),
    "exec_echo": ("ms", True),
    "write_64m_fdatasync": ("MB/s", False),
    "small_500_files": ("ms", True),
}


def run_cmd(
    cmd: list[str], cwd: str, env: dict[str, str], check: bool = True
) -> tuple[float, str, str]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return dt_ms, proc.stdout, proc.stderr


def summarize(samples: list[float]) -> dict[str, Any]:
    ordered = sorted(samples)
    return {
        "n": len(ordered),
        "min": round(ordered[0], 1),
        "p50": round(statistics.median(ordered), 1),
        "mean": round(statistics.mean(ordered), 1),
        "max": round(ordered[-1], 1),
        "samples": [round(x, 2) for x in samples],
    }


def detect_host() -> dict[str, Any]:
    sys_name = platform.system().lower()
    arch = platform.machine().lower()
    if arch == "aarch64":
        arch = "arm64"
    hypervisor = "Virtualization.framework" if sys_name == "darwin" else "Cloud Hypervisor (KVM)"
    return {
        "os": "macos" if sys_name == "darwin" else sys_name,
        "arch": arch,
        "cpu_cores": os.cpu_count() or 0,
        "hypervisor": hypervisor,
    }


def parse_dd_mbs(text: str) -> float:
    for line in text.splitlines():
        if "copied," in line:
            secs = float(line.split("copied,")[1].strip().split()[0])
            return 64.0 / secs
    raise RuntimeError(f"could not parse dd throughput from output:\n{text}")


def bench_cw(
    cw_bin: str,
    vcpus: int,
    memory_gib: int,
    n_lifecycle: int,
    n_exec: int,
    image: str | None,
) -> tuple[str, dict[str, dict[str, Any]]]:
    env = os.environ.copy()
    _, ver_out, _ = run_cmd([cw_bin, "--version"], cwd=os.getcwd(), env=env)
    version = ver_out.strip().splitlines()[0] if ver_out.strip() else "unknown"

    with tempfile.TemporaryDirectory(prefix="cw-bench-ws-") as ws:
        ws_basename = Path(ws).name
        create_base = [
            cw_bin,
            "create",
            "--local",
            "--no-file",
            "--no-profile",
            "--yes",
            "--cpu",
            str(vcpus),
            "--memory",
            f"{memory_gib}Gi",
        ]
        if image:
            create_base.extend(["--image", image])

        # Warm supervisor + cached image + disk templates once
        run_cmd([cw_bin, "rm", "--local", "cw-bench-warm", "--yes"], ws, env, check=False)
        run_cmd([*create_base, "--name", "cw-bench-warm"], ws, env)
        run_cmd([cw_bin, "rm", "--local", "cw-bench-warm", "--yes"], ws, env)

        create_ready: list[float] = []
        create_tti: list[float] = []
        stop_ms: list[float] = []
        resume_tti: list[float] = []
        rm_ms: list[float] = []
        write_mbs: list[float] = []
        small_files_ms: list[float] = []
        exec_true: list[float] = []
        exec_echo: list[float] = []

        for i in range(n_lifecycle):
            name = f"cw-bench-{i}"
            run_cmd([cw_bin, "rm", "--local", name, "--yes"], ws, env, check=False)
            t_create, _, _ = run_cmd([*create_base, "--name", name], ws, env)
            t_e0, _, _ = run_cmd([cw_bin, "exec", "--local", name, "--", "echo", "ok"], ws, env)
            create_ready.append(t_create)
            create_tti.append(t_create + t_e0)

            if i == 0:
                for _ in range(n_exec):
                    dt, _, _ = run_cmd([cw_bin, "exec", "--local", name, "--", "true"], ws, env)
                    exec_true.append(dt)
                for _ in range(n_exec):
                    dt, _, _ = run_cmd(
                        [cw_bin, "exec", "--local", name, "--", "echo", "ok"], ws, env
                    )
                    exec_echo.append(dt)

            _, dd_out, dd_err = run_cmd(
                [
                    cw_bin,
                    "exec",
                    "--local",
                    name,
                    "--",
                    "sh",
                    "-c",
                    f"dd if=/dev/zero of=/workspace/{ws_basename}/bench.bin bs=1M count=64 conv=fdatasync 2>&1 && rm -f /workspace/{ws_basename}/bench.bin",
                ],
                ws,
                env,
            )
            write_mbs.append(parse_dd_mbs(dd_out + "\n" + dd_err))

            dt_sf, _, _ = run_cmd(
                [
                    cw_bin,
                    "exec",
                    "--local",
                    name,
                    "--",
                    "sh",
                    "-c",
                    f"d=/workspace/{ws_basename}/sf && rm -rf $d && mkdir -p $d && for j in $(seq 1 500); do printf x > $d/f$j; done && rm -rf $d",
                ],
                ws,
                env,
            )
            small_files_ms.append(dt_sf)

            t_stop, _, _ = run_cmd([cw_bin, "stop", "--local", name], ws, env)
            stop_ms.append(t_stop)

            t_start, _, _ = run_cmd([cw_bin, "start", "--local", name], ws, env)
            t_e1, _, _ = run_cmd([cw_bin, "exec", "--local", name, "--", "echo", "ok"], ws, env)
            resume_tti.append(t_start + t_e1)

            t_rm, _, _ = run_cmd([cw_bin, "rm", "--local", name, "--yes"], ws, env)
            rm_ms.append(t_rm)

    return version, {
        "cold_create_ready": summarize(create_ready),
        "cold_create_to_exec": summarize(create_tti),
        "resume_to_exec": summarize(resume_tti),
        "stop": summarize(stop_ms),
        "destroy_running": summarize(rm_ms),
        "exec_true": summarize(exec_true),
        "exec_echo": summarize(exec_echo),
        "write_64m_fdatasync": summarize(write_mbs),
        "small_500_files": summarize(small_files_ms),
    }


def bench_sbx(
    sbx_bin: str, vcpus: int, memory_gib: int, n_lifecycle: int, n_exec: int
) -> tuple[str, dict[str, dict[str, Any]]]:
    env = os.environ.copy()
    _, ver_out, _ = run_cmd([sbx_bin, "version"], cwd=os.getcwd(), env=env)
    version = ver_out.strip().splitlines()[0] if ver_out.strip() else "unknown"

    with tempfile.TemporaryDirectory(prefix="sbx-bench-ws-") as ws:
        # Warm daemon + default shell image once
        run_cmd([sbx_bin, "--no-input", "rm", "--force", "sbx-bench-warm"], ws, env, check=False)
        run_cmd(
            [
                sbx_bin,
                "create",
                "--pull",
                "missing",
                "--name",
                "sbx-bench-warm",
                "--cpus",
                str(vcpus),
                "--memory",
                f"{memory_gib}g",
                "shell",
                ws,
            ],
            ws,
            env,
        )
        run_cmd([sbx_bin, "exec", "sbx-bench-warm", "echo", "ok"], ws, env)
        run_cmd([sbx_bin, "--no-input", "rm", "--force", "sbx-bench-warm"], ws, env)

        create_ready: list[float] = []
        create_tti: list[float] = []
        stop_ms: list[float] = []
        resume_tti: list[float] = []
        rm_ms: list[float] = []
        write_mbs: list[float] = []
        small_files_ms: list[float] = []
        exec_true: list[float] = []
        exec_echo: list[float] = []

        for i in range(n_lifecycle):
            name = f"sbx-bench-{i}"
            run_cmd([sbx_bin, "--no-input", "rm", "--force", name], ws, env, check=False)
            t_create, _, _ = run_cmd(
                [
                    sbx_bin,
                    "create",
                    "--pull",
                    "missing",
                    "--name",
                    name,
                    "--cpus",
                    str(vcpus),
                    "--memory",
                    f"{memory_gib}g",
                    "shell",
                    ws,
                ],
                ws,
                env,
            )
            t_e0, _, _ = run_cmd([sbx_bin, "exec", name, "echo", "ok"], ws, env)
            create_ready.append(t_create)
            create_tti.append(t_create + t_e0)

            if i == 0:
                for _ in range(n_exec):
                    dt, _, _ = run_cmd([sbx_bin, "exec", name, "true"], ws, env)
                    exec_true.append(dt)
                for _ in range(n_exec):
                    dt, _, _ = run_cmd([sbx_bin, "exec", name, "echo", "ok"], ws, env)
                    exec_echo.append(dt)

            _, dd_out, dd_err = run_cmd(
                [
                    sbx_bin,
                    "exec",
                    name,
                    "sh",
                    "-c",
                    f"dd if=/dev/zero of={ws}/bench.bin bs=1M count=64 conv=fdatasync 2>&1 && rm -f {ws}/bench.bin",
                ],
                ws,
                env,
            )
            write_mbs.append(parse_dd_mbs(dd_out + "\n" + dd_err))

            dt_sf, _, _ = run_cmd(
                [
                    sbx_bin,
                    "exec",
                    name,
                    "sh",
                    "-c",
                    f"d={ws}/sf && rm -rf $d && mkdir -p $d && for j in $(seq 1 500); do printf x > $d/f$j; done && rm -rf $d",
                ],
                ws,
                env,
            )
            small_files_ms.append(dt_sf)

            t_stop, _, _ = run_cmd([sbx_bin, "--no-input", "stop", name], ws, env)
            stop_ms.append(t_stop)

            t_resume, _, _ = run_cmd([sbx_bin, "exec", name, "echo", "ok"], ws, env)
            resume_tti.append(t_resume)

            t_rm, _, _ = run_cmd([sbx_bin, "--no-input", "rm", "--force", name], ws, env)
            rm_ms.append(t_rm)

    return version, {
        "cold_create_ready": summarize(create_ready),
        "cold_create_to_exec": summarize(create_tti),
        "resume_to_exec": summarize(resume_tti),
        "stop": summarize(stop_ms),
        "destroy_running": summarize(rm_ms),
        "exec_true": summarize(exec_true),
        "exec_echo": summarize(exec_echo),
        "write_64m_fdatasync": summarize(write_mbs),
        "small_500_files": summarize(small_files_ms),
    }


def to_bmf(result: dict[str, Any], subject: str = "cw") -> dict[str, Any]:
    """Convert a schema_version=1 result document into Bencher Metric Format (BMF) JSON."""
    bmf: dict[str, Any] = {}
    for metric_name, entry in result.get("metrics", {}).items():
        subject_stats = entry.get(subject)
        if not subject_stats:
            continue
        unit = entry.get("unit", "ms")
        measure_key = "latency" if unit == "ms" else "throughput"
        # Bencher expects nanoseconds for `latency` or raw scalar for custom measures.
        scale = 1_000_000.0 if measure_key == "latency" else 1.0
        bmf[f"local_vm/{metric_name}"] = {
            measure_key: {
                "value": round(subject_stats["p50"] * scale, 2),
                "lower_value": round(subject_stats["min"] * scale, 2),
                "upper_value": round(subject_stats["max"] * scale, 2),
            }
        }
    return bmf


def main() -> None:
    parser = argparse.ArgumentParser(description="Codewire local VM benchmark harness")
    parser.add_argument("--subject", choices=("cw", "sbx", "both"), default="cw")
    parser.add_argument("--cw-bin", default="cw")
    parser.add_argument("--sbx-bin", default="sbx")
    parser.add_argument("--image", default=None, help="Optional pinned workspace image digest for cw")
    parser.add_argument("--vcpus", type=int, default=2)
    parser.add_argument("--memory-gib", type=int, default=4)
    parser.add_argument("--n-lifecycle", type=int, default=5)
    parser.add_argument("--n-exec", type=int, default=20)
    parser.add_argument("--out", help="Write schema_version=1 JSON results to this path")
    parser.add_argument("--bmf", help="Also write Bencher Metric Format (BMF) JSON to this path")
    parser.add_argument("--bmf-subject", default="cw", help="Subject to export to BMF (default: cw)")
    parser.add_argument("--to-bmf", help="Convert an existing schema_version=1 JSON file to BMF and exit")
    args = parser.parse_args()

    if args.to_bmf:
        data = json.loads(Path(args.to_bmf).read_text(encoding="utf-8"))
        bmf = to_bmf(data, subject=args.bmf_subject)
        rendered = json.dumps(bmf, indent=2) + "\n"
        if args.bmf:
            Path(args.bmf).write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
        return

    subjects: dict[str, Any] = {}
    raw_by_subject: dict[str, dict[str, Any]] = {}

    if args.subject in ("cw", "both"):
        ver, metrics = bench_cw(
            args.cw_bin, args.vcpus, args.memory_gib, args.n_lifecycle, args.n_exec, args.image
        )
        subjects["cw"] = {"version": ver}
        raw_by_subject["cw"] = metrics

    if args.subject in ("sbx", "both"):
        ver, metrics = bench_sbx(
            args.sbx_bin, args.vcpus, args.memory_gib, args.n_lifecycle, args.n_exec
        )
        subjects["sbx"] = {"version": ver}
        raw_by_subject["sbx"] = metrics

    combined_metrics: dict[str, Any] = {}
    for name, (unit, lower_is_better) in METRIC_SPECS.items():
        entry: dict[str, Any] = {"unit": unit, "lower_is_better": lower_is_better}
        for subj, m in raw_by_subject.items():
            if name in m:
                entry[subj] = m[name]
        combined_metrics[name] = entry

    doc = {
        "schema_version": SCHEMA_VERSION,
        "recorded_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": detect_host(),
        "config": {
            "vcpus": args.vcpus,
            "memory_gib": args.memory_gib,
            "cached_image": True,
            "n_lifecycle": args.n_lifecycle,
            "n_exec": args.n_exec,
        },
        "subjects": subjects,
        "metrics": combined_metrics,
    }
    rendered = json.dumps(doc, indent=2) + "\n"
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")

    if args.bmf:
        bmf = to_bmf(doc, subject=args.bmf_subject)
        Path(args.bmf).parent.mkdir(parents=True, exist_ok=True)
        Path(args.bmf).write_text(json.dumps(bmf, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
