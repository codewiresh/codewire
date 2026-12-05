"""Orchestration crate-split layer boundary.

Stage 1 of the codewire-orchestration crate split separates the HTTP/Connect
API surface (`crates/codewire-orchestration`: `api/`, `connect/`,
`access_profiles*`, `audit_reports*`, `main.rs`, `bin/`, `lib.rs`) from the
worker/lifecycle/sandbox/egress base crate (`crates/codewire-orchestration-core`).

This check enforces both directions of that boundary:
1. `crates/codewire-orchestration-core` must not depend on `codewire-orchestration`
   in `Cargo.toml` or reference `codewire_orchestration::` / `crate::api` /
   `crate::connect` in its Rust sources.
2. `crates/codewire-orchestration/src/` may contain only the top-layer paths;
   base modules belong in `crates/codewire-orchestration-core/src/`.
"""

from __future__ import annotations

from .shared import *

ORCH_SRC = "crates/codewire-orchestration/src/"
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
CORE_UPWARD_REF = re.compile(r"\b(?:codewire_orchestration::|crate::(?:api|connect)\b)")
CORE_MANIFEST_DEP = re.compile(r"^\s*codewire-orchestration\s*=")


def is_core_source(path: str) -> bool:
    return path.startswith(CORE_SRC) and path.endswith(".rs")


def is_misplaced_base_source(path: str) -> bool:
    return path.startswith(ORCH_SRC) and path.endswith(".rs") and not TOP_LAYER.search(path)


def violations(path: str, text: str) -> list[str]:
    if path == CORE_MANIFEST:
        failures: list[str] = []
        for lineno, line in enumerate(text.splitlines(), 1):
            if CORE_MANIFEST_DEP.search(line):
                failures.append(
                    f"{path}:{lineno}: codewire-orchestration-core must not depend on "
                    f"codewire-orchestration (infra#1534)"
                )
        return failures
    if is_misplaced_base_source(path):
        return [
            f"{path}: non-top-layer Rust source inside codewire-orchestration; "
            f"base modules belong in crates/codewire-orchestration-core/src/ (infra#1534)"
        ]
    if not is_core_source(path):
        return []
    failures = []
    for lineno, line in enumerate(text.splitlines(), 1):
        match = CORE_UPWARD_REF.search(line)
        if match:
            failures.append(
                f"{path}:{lineno}: codewire-orchestration-core references {match.group(0)}; "
                f"keep api/connect references inside codewire-orchestration (infra#1534)"
            )
    return failures


def self_test() -> list[str]:
    failures: list[str] = []

    def expect(condition: object, message: str) -> None:
        if not condition:
            failures.append(f"orchestration layer boundary self-test: {message}")

    core_file = "crates/codewire-orchestration-core/src/worker/example.rs"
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
    ):
        expect(len(violations(core_file, bad)) == 1, f"core upward ref admitted: {bad!r}")
    expect(
        len(violations(CORE_MANIFEST, "codewire-orchestration = { workspace = true }\n")) == 1,
        "core manifest upward dep admitted",
    )
    expect(
        not violations(CORE_MANIFEST, "codewire-server-core = { workspace = true }\n"),
        "valid core manifest dep refused",
    )
    expect(
        len(violations("crates/codewire-orchestration/src/worker/example.rs", "pub fn f() {}")) == 1,
        "misplaced base file in codewire-orchestration admitted",
    )
    for ok in (
        "use crate::quota::OrgQuota;",
        "use crate::daemon_rpc::cluster_daemon_endpoint;",
        "use crate::network_policies::EnvironmentPolicyView;",
    ):
        expect(not violations(core_file, ok), f"valid core ref refused: {ok!r}")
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
        if path == CORE_MANIFEST or is_core_source(path) or is_misplaced_base_source(path)
    )
    failures: list[str] = []
    for path in paths:
        failures.extend(violations(path, read_text(path)))
    if report("orchestration layer boundary", failures):
        return 1
    core_count = sum(1 for path in paths if is_core_source(path))
    print(f"orchestration layer boundary: OK ({core_count} core Rust files)")
    return 0
