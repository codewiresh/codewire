#!/usr/bin/env python3
"""Layer 1 static CI anti-regression guards.

Enforces fast static contracts against .gitea/workflows/ci.yaml, Cargo.toml,
scripts/ci/setup/build-once.sh, and scripts/ci/ci-job-budgets.json so known
PR/MQ CI latency regressions are blocked before merge:

1. sccache multi-level read-only trap: while pinned sccache < 0.18, warm
   untrusted builds (trust=protected-read with BUILD_ONCE_COLD != true) must
   not combine SCCACHE_MULTILEVEL_CHAIN=disk,s3 with
   SCCACHE_S3_RW_MODE=READ_ONLY, and every ci.yaml job declaring
   sccache="local" in ci-job-budgets.json must configure writable local disk
   sccache.
2. CI Cargo profiles: every [profile.ci*] table in Cargo.toml (outside the
   explicit allowlist) must set lto = "off" (rejecting lto = false, which runs
   thin-local LTO) and effective opt-level <= 2, and PR/MQ jobs in ci.yaml must
   never pass --release or --profile release to cargo.
3. Serial cargo fmt in post-build shards: post-build jobs needing rust-compile
   must not invoke cargo fmt directly, and rust-transport package shards must
   set RUST_SKIP_FORMAT_CHECK='true' unconditionally so formatting stays in a
   pre-build parallel job.
4. Job budget manifest schema: scripts/ci/ci-job-budgets.json entries must
   satisfy the p50 budget cap (<= 210s unless exception_issue is set) and valid
   enum fields.
"""

from pathlib import Path
import json
import re
import sys
import tomllib
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[3]
CI_YAML = ROOT / ".gitea/workflows/ci.yaml"
CARGO_TOML = ROOT / "Cargo.toml"
BUILD_ONCE = ROOT / "scripts/ci/setup/build-once.sh"
LOCAL_RUST_CACHE = ROOT / "scripts/ci/verify/local-rust-cache.sh"
BUDGETS_JSON = ROOT / "scripts/ci/ci-job-budgets.json"

_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

# TODO(#9127): remove once #9127 lands and drops disk,s3+READ_ONLY on warm
# untrusted builds in scripts/ci/setup/build-once.sh.
ALLOW_IN_FLIGHT_9127_BUILD_ONCE_WARM_MULTILEVEL = True

# TODO(#9127): remove once #9127 sets RUST_SKIP_FORMAT_CHECK: 'true' on all
# rust-packages shards in .gitea/workflows/ci.yaml.
ALLOW_IN_FLIGHT_9127_SHARD1_FMT_EXPR = "${{ matrix.shard.slug != '1' && 'true' || '' }}"

# TODO(#9129): remove once #9129 adds local sccache to rust-stack-frames in
# .gitea/workflows/ci.yaml.
ALLOW_IN_FLIGHT_9129_STACK_FRAMES_NO_SCCACHE = True

# Explicit allowlist of legacy [profile.ci*] tables that predate this guard.
# Any new [profile.ci*] table (e.g. [profile.ci-stack]) must set lto = "off"
# and opt-level <= 2.
# TODO(#9129): remove "ci" once [profile.ci] is updated or retired after
# [profile.ci-stack] lands in #9129.
CI_PROFILE_ALLOWLIST = {
    "ci",
}

VALID_SCCACHE_MODES = {"local", "r2", "none"}
VALID_STAGES = {"pre-build", "build", "post-build"}
ISSUE_REF_RE = re.compile(r"^(?:codewire)?#\d+$")
SCCACHE_VER_RE = re.compile(r"CODEWIRE_LOCAL_SCCACHE_VERSION='sccache (\d+)\.(\d+)\.(\d+)'")
CARGO_RELEASE_RE = re.compile(r"\bcargo\b[^\n]*(?:--release\b|--profile(?:=|\s+)release\b)")
CARGO_FMT_RE = re.compile(r"\bcargo\s+fmt\b")


def load_yaml(text):
    data = yaml.load(text, Loader=_YAML_LOADER)
    if True in data and "on" not in data:
        data["on"] = data.pop(True)
    return data


def pinned_sccache_version(local_rust_cache_text):
    match = SCCACHE_VER_RE.search(local_rust_cache_text)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def _extract_shell_function(text, func_name):
    match = re.search(rf"^{re.escape(func_name)}\(\)\s*\{{", text, re.M)
    if not match:
        return None
    end = re.search(r"^\}", text[match.end():], re.M)
    if not end:
        return text[match.start():]
    return text[match.start():match.end() + end.end()]


def sccache_warm_readonly_errors(
    build_once_text,
    ci_text,
    budgets,
    sccache_version,
    *,
    allow_in_flight=False,
):
    """Detect sccache < 0.18 disk,s3 + READ_ONLY trap on warm untrusted builds."""
    errors = []
    if sccache_version is None:
        return ["unable to determine pinned sccache version from local-rust-cache.sh"]
    if sccache_version >= (0, 18, 0):
        return []

    fn_body = _extract_shell_function(build_once_text, "sccache_shared")
    if fn_body is None:
        errors.append("build-once.sh is missing sccache_shared()")
    else:
        checks_multilevel = "SCCACHE_MULTILEVEL_CHAIN" in fn_body and "disk,s3" in fn_body
        checks_readonly = "SCCACHE_S3_RW_MODE" in fn_body and "READ_ONLY" in fn_body
        gates_on_cold = "BUILD_ONCE_COLD" in fn_body
        if checks_multilevel and checks_readonly and not gates_on_cold:
            if not (allow_in_flight and ALLOW_IN_FLIGHT_9127_BUILD_ONCE_WARM_MULTILEVEL):
                errors.append(
                    "build-once.sh sccache_shared() allows SCCACHE_MULTILEVEL_CHAIN=disk,s3 "
                    "with SCCACHE_S3_RW_MODE=READ_ONLY on warm untrusted builds (sccache < 0.18 "
                    "blocks L0 disk writes when L1 is READ_ONLY); gate protected-read on BUILD_ONCE_COLD=true"
                )

    workflow = load_yaml(ci_text)
    jobs = workflow.get("jobs") or {}
    budget_jobs = (budgets or {}).get("jobs") or {}
    for job_name, job in jobs.items():
        steps = job.get("steps") or []
        job_env = job.get("env") or {}
        for index, step in enumerate(steps):
            run = str(step.get("run", ""))
            env = {**job_env, **(step.get("env") or {})}
            combined = run + "\n" + "\n".join(f"{k}={v}" for k, v in env.items())
            if (
                "SCCACHE_MULTILEVEL_CHAIN=disk,s3" in combined
                and "SCCACHE_S3_RW_MODE=READ_ONLY" in combined
                and "BUILD_ONCE_COLD" not in combined
            ):
                errors.append(
                    f"ci.yaml {job_name} step {index} combines SCCACHE_MULTILEVEL_CHAIN=disk,s3 "
                    "with SCCACHE_S3_RW_MODE=READ_ONLY on a warm build"
                )

        budget = budget_jobs.get(job_name)
        if budget and budget.get("sccache") == "local":
            all_runs = "\n".join(str(step.get("run", "")) for step in steps)
            has_local_sccache = (
                "CODEWIRE_SCCACHE_REQUEST=local" in all_runs
                or "scripts/ci/setup/build-once.sh" in all_runs
                or any(
                    str((step.get("env") or {}).get("CODEWIRE_SCCACHE_REQUEST", "")) == "local"
                    for step in steps
                )
            )
            if not has_local_sccache:
                if (
                    allow_in_flight
                    and ALLOW_IN_FLIGHT_9129_STACK_FRAMES_NO_SCCACHE
                    and job_name == "rust-stack-frames"
                ):
                    continue
                errors.append(
                    f"ci.yaml {job_name} declares sccache='local' in ci-job-budgets.json "
                    "but does not configure writable local disk sccache"
                )
    return errors


def ci_cargo_profile_errors(cargo_toml_text, ci_text, *, allowlist=None):
    """Reject CI Cargo profiles with opt-level > 2 or lto != 'off', and --release in ci.yaml."""
    errors = []
    allowed = set(CI_PROFILE_ALLOWLIST if allowlist is None else allowlist)
    data = tomllib.loads(cargo_toml_text)
    profiles = data.get("profile") or {}
    for name, table in sorted(profiles.items()):
        if name != "ci" and not name.startswith("ci-"):
            continue
        if name in allowed:
            continue
        if not isinstance(table, dict):
            continue
        inherits = table.get("inherits")
        if "opt-level" in table:
            opt_level = table["opt-level"]
        elif inherits == "release":
            # Cargo's built-in release profile defaults to opt-level = 3.
            opt_level = 3
        elif inherits == "dev":
            opt_level = 0
        else:
            opt_level = None

        if not isinstance(opt_level, int) or opt_level > 2:
            errors.append(
                f"Cargo.toml [profile.{name}] has effective opt-level={opt_level!r} "
                "(must be an integer <= 2 for CI profiles)"
            )

        lto = table.get("lto")
        if lto != "off":
            errors.append(
                f'Cargo.toml [profile.{name}] has lto={lto!r} '
                '(must explicitly set lto = "off"; lto = false still runs thin-local LTO)'
            )

    workflow = load_yaml(ci_text)
    for job_name, job in (workflow.get("jobs") or {}).items():
        for index, step in enumerate(job.get("steps") or []):
            run = str(step.get("run", ""))
            for line in run.splitlines():
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if CARGO_RELEASE_RE.search(stripped):
                    errors.append(
                        f"ci.yaml {job_name} step {index} invokes cargo with --release/--profile release: {stripped}"
                    )
    return errors


def serial_cargo_fmt_shard_errors(ci_text, *, allow_in_flight=False):
    """Forbid serial cargo fmt in post-build shards needing rust-compile."""
    errors = []
    workflow = load_yaml(ci_text)
    jobs = workflow.get("jobs") or {}
    for job_name, job in jobs.items():
        needs = job.get("needs") or []
        if isinstance(needs, str):
            needs = [needs]
        if "rust-compile" not in needs:
            continue
        job_env = job.get("env") or {}
        for index, step in enumerate(job.get("steps") or []):
            run = str(step.get("run", ""))
            for line in run.splitlines():
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if CARGO_FMT_RE.search(stripped):
                    errors.append(
                        f"ci.yaml post-build job {job_name} step {index} runs cargo fmt serially: {stripped}"
                    )
            if "run-product-verification.sh rust-transport" in run:
                env = {**job_env, **(step.get("env") or {})}
                shard_kind = str(env.get("RUST_TRANSPORT_SHARD", "all"))
                if shard_kind not in {"all", "packages"}:
                    continue
                skip_fmt = env.get("RUST_SKIP_FORMAT_CHECK")
                if str(skip_fmt).lower() != "true":
                    if (
                        allow_in_flight
                        and job_name == "rust-packages"
                        and str(skip_fmt) == ALLOW_IN_FLIGHT_9127_SHARD1_FMT_EXPR
                    ):
                        continue
                    errors.append(
                        f"ci.yaml post-build shard {job_name} step {index} must set "
                        f"RUST_SKIP_FORMAT_CHECK: 'true' (got {skip_fmt!r})"
                    )
    return errors


def budget_manifest_schema_errors(budgets):
    """Validate scripts/ci/ci-job-budgets.json internal schema and p50 caps."""
    errors = []
    if not isinstance(budgets, dict):
        return ["ci-job-budgets.json root must be a JSON object"]
    cap = budgets.get("max_pr_p50_budget_seconds")
    if not isinstance(cap, int) or cap <= 0 or cap > 210:
        errors.append(f"max_pr_p50_budget_seconds must be an int in 1..=210, got {cap!r}")
        cap = 210
    jobs = budgets.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return errors + ["ci-job-budgets.json must define a non-empty 'jobs' mapping"]
    for name, entry in sorted(jobs.items()):
        if not isinstance(entry, dict):
            errors.append(f"ci-job-budgets.json {name} entry must be an object")
            continue
        p50 = entry.get("p50_budget_seconds")
        if not isinstance(p50, int) or p50 <= 0:
            errors.append(f"ci-job-budgets.json {name} p50_budget_seconds must be a positive int, got {p50!r}")
        elif p50 > cap:
            issue = entry.get("exception_issue")
            if not isinstance(issue, str) or not ISSUE_REF_RE.fullmatch(issue):
                errors.append(
                    f"ci-job-budgets.json {name} p50_budget_seconds={p50} exceeds cap {cap} "
                    "without a valid exception_issue (e.g. '#3013')"
                )
        if entry.get("sccache") not in VALID_SCCACHE_MODES:
            errors.append(
                f"ci-job-budgets.json {name} sccache={entry.get('sccache')!r} "
                f"not in {sorted(VALID_SCCACHE_MODES)}"
            )
        if entry.get("critical_path_stage") not in VALID_STAGES:
            errors.append(
                f"ci-job-budgets.json {name} critical_path_stage={entry.get('critical_path_stage')!r} "
                f"not in {sorted(VALID_STAGES)}"
            )
        pool = entry.get("runner_pool")
        if not isinstance(pool, str) or not pool:
            errors.append(f"ci-job-budgets.json {name} runner_pool must be a non-empty string")
    return errors


class CiSpeedGuardsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ci_text = CI_YAML.read_text()
        cls.cargo_toml_text = CARGO_TOML.read_text()
        cls.build_once_text = BUILD_ONCE.read_text()
        cls.local_cache_text = LOCAL_RUST_CACHE.read_text()
        cls.budgets = json.loads(BUDGETS_JSON.read_text())
        cls.sccache_version = pinned_sccache_version(cls.local_cache_text)

    def test_repository_sccache_warm_readonly_guard(self):
        self.assertEqual(
            sccache_warm_readonly_errors(
                self.build_once_text,
                self.ci_text,
                self.budgets,
                self.sccache_version,
                allow_in_flight=True,
            ),
            [],
        )

    def test_repository_ci_cargo_profiles(self):
        self.assertEqual(ci_cargo_profile_errors(self.cargo_toml_text, self.ci_text), [])

    def test_repository_no_serial_cargo_fmt_in_shards(self):
        self.assertEqual(serial_cargo_fmt_shard_errors(self.ci_text, allow_in_flight=True), [])

    def test_repository_budget_manifest_schema(self):
        self.assertEqual(budget_manifest_schema_errors(self.budgets), [])

    def test_negative_warm_multilevel_readonly_in_build_once_fails(self):
        bad_build_once = """
sccache_shared() {
  [ "${SCCACHE_MULTILEVEL_CHAIN:-}" = disk,s3 ] || return 1
  if [ "$trust" = protected-read ]; then
    [ "${SCCACHE_S3_RW_MODE:-}" = READ_ONLY ] || return 1
  fi
}
"""
        errors = sccache_warm_readonly_errors(
            bad_build_once,
            "on: push\njobs: {}\n",
            {"jobs": {}},
            (0, 17, 0),
            allow_in_flight=False,
        )
        self.assertTrue(any("BUILD_ONCE_COLD" in e for e in errors), errors)

    def test_positive_cold_gated_multilevel_readonly_passes(self):
        good_build_once = """
sccache_shared() {
  [ "${SCCACHE_MULTILEVEL_CHAIN:-}" = disk,s3 ] || return 1
  if [ "$trust" = protected-read ]; then
    [ "${BUILD_ONCE_COLD:-false}" = true ] || return 1
    [ "${SCCACHE_S3_RW_MODE:-}" = READ_ONLY ] || return 1
  fi
}
"""
        self.assertEqual(
            sccache_warm_readonly_errors(
                good_build_once,
                "on: push\njobs: {}\n",
                {"jobs": {}},
                (0, 17, 0),
                allow_in_flight=False,
            ),
            [],
        )

    def test_negative_ci_yaml_warm_multilevel_readonly_fails(self):
        bad_ci = """
on: push
jobs:
  bad-compile:
    steps:
      - run: |
          export SCCACHE_MULTILEVEL_CHAIN=disk,s3
          export SCCACHE_S3_RW_MODE=READ_ONLY
          cargo test
"""
        good_build_once = "sccache_shared() {\n  [ \"${BUILD_ONCE_COLD:-false}\" = true ] || return 1\n}\n"
        errors = sccache_warm_readonly_errors(
            good_build_once,
            bad_ci,
            {"jobs": {}},
            (0, 17, 0),
            allow_in_flight=False,
        )
        self.assertTrue(any("bad-compile" in e for e in errors), errors)

    def test_negative_ci_profile_opt_level_3_or_lto_false_fails(self):
        bad_toml = """
[profile.ci-stack]
inherits = "release"
lto = false
codegen-units = 16
"""
        errors = ci_cargo_profile_errors(bad_toml, "on: push\njobs: {}\n", allowlist=set())
        self.assertTrue(any("opt-level=3" in e for e in errors), errors)
        self.assertTrue(any("lto=False" in e for e in errors), errors)

    def test_positive_ci_stack_profile_opt_level_2_lto_off_passes(self):
        good_toml = """
[profile.ci-stack]
inherits = "release"
opt-level = 2
lto = "off"
codegen-units = 16
strip = false
"""
        self.assertEqual(
            ci_cargo_profile_errors(good_toml, "on: push\njobs: {}\n", allowlist=set()),
            [],
        )

    def test_negative_ci_yaml_cargo_release_fails(self):
        bad_ci = """
on: push
jobs:
  check:
    steps:
      - run: cargo build --release -p codewire-orchestration
"""
        errors = ci_cargo_profile_errors("", bad_ci, allowlist=set())
        self.assertTrue(any("--release" in e for e in errors), errors)

    def test_negative_serial_cargo_fmt_in_post_build_shard_fails(self):
        bad_ci = """
on: push
jobs:
  rust-packages:
    needs: [verification-selection, rust-compile]
    steps:
      - env:
          RUST_SKIP_FORMAT_CHECK: ''
        run: scripts/ci/verify/run-product-verification.sh rust-transport
"""
        errors = serial_cargo_fmt_shard_errors(bad_ci, allow_in_flight=False)
        self.assertTrue(any("RUST_SKIP_FORMAT_CHECK" in e for e in errors), errors)

    def test_negative_direct_cargo_fmt_in_post_build_job_fails(self):
        bad_ci = """
on: push
jobs:
  rust-features:
    needs: [verification-selection, rust-compile]
    steps:
      - run: cargo fmt --all --check
"""
        errors = serial_cargo_fmt_shard_errors(bad_ci, allow_in_flight=False)
        self.assertTrue(any("cargo fmt" in e for e in errors), errors)

    def test_negative_budget_over_cap_without_exception_fails(self):
        bad_budgets = {
            "max_pr_p50_budget_seconds": 210,
            "jobs": {
                "slow-job": {
                    "runner_pool": "medium-parallel",
                    "p50_budget_seconds": 240,
                    "sccache": "none",
                    "critical_path_stage": "pre-build",
                }
            },
        }
        errors = budget_manifest_schema_errors(bad_budgets)
        self.assertTrue(any("exception_issue" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
