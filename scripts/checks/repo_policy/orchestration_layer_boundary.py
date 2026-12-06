"""Orchestration crate-split layer boundary.

Stage 1 separated the HTTP/Connect API surface (`crates/codewire-orchestration`:
`api/`, `connect/`, `access_profiles*`, `audit_reports*`, `main.rs`, `bin/`,
`lib.rs`) from the base crate (`crates/codewire-orchestration-core`).
Stage 2 separated the worker/lifecycle/Temporal/daemon-RPC middle layer
(`crates/codewire-orchestration-worker`: `worker/`, `temporal*`, `daemon_rpc*`,
`lifecycle/`, `lib.rs`) from the domain/sandbox/runtime/egress base crate
(`crates/codewire-orchestration-core`).

This check enforces every direction of those boundaries:
1. `crates/codewire-orchestration-core` must not depend on
   `codewire-orchestration` or `codewire-orchestration-worker` in `Cargo.toml`,
   nor reference `codewire_orchestration::`, `codewire_orchestration_worker::`,
   `crate::api`, `crate::connect`, `crate::worker`, `crate::temporal`,
   `crate::daemon_rpc`, or `crate::lifecycle` in its Rust sources.
2. `crates/codewire-orchestration-worker` must not depend on
   `codewire-orchestration` in `Cargo.toml` or reference
   `codewire_orchestration::` / `crate::api` / `crate::connect`, and may
   contain only worker-layer paths.
3. `crates/codewire-orchestration/src/` may contain only the top-layer paths;
   base modules belong in `crates/codewire-orchestration-core/src/` or
   `crates/codewire-orchestration-worker/src/`.
"""

from __future__ import annotations

from .shared import *

ORCH_SRC = "crates/codewire-orchestration/src/"
WORKER_SRC = "crates/codewire-orchestration-worker/src/"
WORKER_MANIFEST = "crates/codewire-orchestration-worker/Cargo.toml"
CORE_SRC = "crates/codewire-orchestration-core/src/"
CORE_MANIFEST = "crates/codewire-orchestration-core/Cargo.toml"
TOP_LAYER = re.compile(
    r"^crates/codewire-orchestration/src/(?:"
    r"api(?:\.rs|/)"
    r"|connect(?:\.rs|/)"
    r"|access_profiles(?:\.rs|/)"
    r"|audit_reports(?:\.rs|/)"
    r"|bin/"
    r"|main\.rs$"
    r"|lib\.rs$"
    r")"
)
WORKER_LAYER = re.compile(
    r"^crates/codewire-orchestration-worker/src/(?:"
    r"worker(?:\.rs|/)"
    r"|temporal(?:\.rs|/)"
    r"|daemon_rpc(?:\.rs|/)"
    r"|lifecycle(?:\.rs|/)"
    r"|lib\.rs$"
    r")"
)
CORE_UPWARD_REF = re.compile(
    r"\b(?:codewire_orchestration::|codewire_orchestration_worker::"
    r"|crate::(?:api|connect|worker|temporal|daemon_rpc|lifecycle)\b)"
)
WORKER_UPWARD_REF = re.compile(r"\b(?:codewire_orchestration::|crate::(?:api|connect)\b)")
CORE_MANIFEST_DEP = re.compile(r"^\s*codewire-orchestration(?:-worker)?\s*=")
WORKER_MANIFEST_DEP = re.compile(r"^\s*codewire-orchestration\s*=")


def is_core_source(path: str) -> bool:
    return path.startswith(CORE_SRC) and path.endswith(".rs")


def is_worker_source(path: str) -> bool:
    return path.startswith(WORKER_SRC) and path.endswith(".rs")


def is_misplaced_base_source(path: str) -> bool:
    return path.startswith(ORCH_SRC) and path.endswith(".rs") and not TOP_LAYER.search(path)


def is_misplaced_worker_source(path: str) -> bool:
    return path.startswith(WORKER_SRC) and path.endswith(".rs") and not WORKER_LAYER.search(path)


def violations(path: str, text: str) -> list[str]:
    if path == CORE_MANIFEST:
        failures: list[str] = []
        for lineno, line in enumerate(text.splitlines(), 1):
            if CORE_MANIFEST_DEP.search(line):
                failures.append(
                    f"{path}:{lineno}: codewire-orchestration-core must not depend on "
                    f"codewire-orchestration or codewire-orchestration-worker (infra#1534)"
                )
        return failures
    if path == WORKER_MANIFEST:
        failures = []
        for lineno, line in enumerate(text.splitlines(), 1):
            if WORKER_MANIFEST_DEP.search(line):
                failures.append(
                    f"{path}:{lineno}: codewire-orchestration-worker must not depend on "
                    f"codewire-orchestration (infra#1534)"
                )
        return failures
    if is_misplaced_base_source(path):
        return [
            f"{path}: non-top-layer Rust source inside codewire-orchestration; "
            f"base modules belong in codewire-orchestration-core or "
            f"codewire-orchestration-worker (infra#1534)"
        ]
    if is_misplaced_worker_source(path):
        return [
            f"{path}: non-worker-layer Rust source inside codewire-orchestration-worker; "
            f"domain modules belong in crates/codewire-orchestration-core/src/ (infra#1534)"
        ]
    if is_core_source(path):
        failures = []
        for lineno, line in enumerate(text.splitlines(), 1):
            match = CORE_UPWARD_REF.search(line)
            if match:
                failures.append(
                    f"{path}:{lineno}: codewire-orchestration-core references {match.group(0)}; "
                    f"keep upper-layer references in codewire-orchestration-worker or "
                    f"codewire-orchestration (infra#1534)"
                )
        return failures
    if is_worker_source(path):
        failures = []
        for lineno, line in enumerate(text.splitlines(), 1):
            match = WORKER_UPWARD_REF.search(line)
            if match:
                failures.append(
                    f"{path}:{lineno}: codewire-orchestration-worker references {match.group(0)}; "
                    f"keep api/connect references inside codewire-orchestration (infra#1534)"
                )
        return failures
    return []


def self_test() -> list[str]:
    failures: list[str] = []

    def expect(condition: object, message: str) -> None:
        if not condition:
            failures.append(f"orchestration layer boundary self-test: {message}")

    core_file = "crates/codewire-orchestration-core/src/sandbox/example.rs"
    worker_file = "crates/codewire-orchestration-worker/src/worker/example.rs"
    top_paths = (
        "crates/codewire-orchestration/src/api/example.rs",
        "crates/codewire-orchestration/src/connect/example.rs",
        "crates/codewire-orchestration/src/access_profiles.rs",
        "crates/codewire-orchestration/src/access_profiles/store.rs",
        "crates/codewire-orchestration/src/audit_reports.rs",
        "crates/codewire-orchestration/src/audit_reports/service.rs",
        "crates/codewire-orchestration/src/bin/tool.rs",
        "crates/codewire-orchestration/src/main.rs",
        "crates/codewire-orchestration/src/lib.rs",
    )
    for bad in (
        "use crate::api::environments::OrgQuota;",
        "let x = crate::connect::audit::record_policy_edited();",
        "use codewire_orchestration::api::ApiState;",
        "use codewire_orchestration_worker::worker::WorkerContext;",
        "use crate::worker::WorkerContext;",
        "use crate::temporal::EnvironmentCommand;",
        "use crate::daemon_rpc::cluster_daemon_endpoint;",
        "use crate::lifecycle::Service;",
    ):
        expect(len(violations(core_file, bad)) == 1, f"core upward ref admitted: {bad!r}")
    for bad in (
        "use crate::api::environments::OrgQuota;",
        "let x = crate::connect::audit::record_policy_edited();",
        "use codewire_orchestration::api::ApiState;",
    ):
        expect(len(violations(worker_file, bad)) == 1, f"worker upward ref admitted: {bad!r}")
    expect(
        len(violations(CORE_MANIFEST, "codewire-orchestration = { workspace = true }\n")) == 1,
        "core manifest upward dep admitted",
    )
    expect(
        len(violations(CORE_MANIFEST, "codewire-orchestration-worker = { workspace = true }\n")) == 1,
        "core manifest worker dep admitted",
    )
    expect(
        len(violations(WORKER_MANIFEST, "codewire-orchestration = { workspace = true }\n")) == 1,
        "worker manifest top dep admitted",
    )
    expect(
        not violations(WORKER_MANIFEST, "codewire-orchestration-core = { workspace = true }\n"),
        "valid worker manifest core dep refused",
    )
    expect(
        not violations(CORE_MANIFEST, "codewire-server-core = { workspace = true }\n"),
        "valid core manifest dep refused",
    )
    expect(
        len(violations("crates/codewire-orchestration/src/worker/example.rs", "pub fn f() {}")) == 1,
        "misplaced base file in codewire-orchestration admitted",
    )
    expect(
        len(violations("crates/codewire-orchestration-worker/src/sandbox/example.rs", "pub fn f() {}")) == 1,
        "misplaced core file in codewire-orchestration-worker admitted",
    )
    for ok in (
        "use crate::quota::OrgQuota;",
        "use crate::worker_config::SandboxWorkerCfg;",
        "use crate::network_policies::EnvironmentPolicyView;",
    ):
        expect(not violations(core_file, ok), f"valid core ref refused: {ok!r}")
    for ok in (
        "use crate::quota::OrgQuota;",
        "use crate::daemon_rpc::cluster_daemon_endpoint;",
        "use crate::worker::WorkerContext;",
    ):
        expect(not violations(worker_file, ok), f"valid worker ref refused: {ok!r}")
    for top in top_paths:
        expect(
            not violations(top, "use crate::api::ApiState;\nuse crate::connect::audit;\n"),
            f"top-layer path refused: {top}",
        )
    expect(
        not violations("crates/codewire-billing/src/lib.rs", "use crate::api::Foo;"),
        "other crate was refused",
    )
    return failures


def check_orchestration_layer_boundary(args: argparse.Namespace) -> int:
    if args.self_test:
        if report("orchestration layer boundary", self_test()):
            return 1
        print("orchestration layer boundary: OK (self-test)")
        return 0
    all_files = git_source_files()
    paths = sorted(
        path
        for path in all_files
        if path in (CORE_MANIFEST, WORKER_MANIFEST)
        or is_core_source(path)
        or is_worker_source(path)
        or is_misplaced_base_source(path)
        or is_misplaced_worker_source(path)
    )
    failures: list[str] = []
    for path in paths:
        failures.extend(violations(path, read_text(path)))
    if report("orchestration layer boundary", failures):
        return 1
    core_count = sum(1 for path in paths if is_core_source(path))
    worker_count = sum(1 for path in paths if is_worker_source(path))
    print(f"orchestration layer boundary: OK ({core_count} core, {worker_count} worker Rust files)")
    return 0
