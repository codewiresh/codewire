"""Orchestration base modules must not depend upward on the API/Connect top layer.

Stage 1 of the codewire-orchestration crate split separates the HTTP/Connect
API surface (`api/`, `connect/`, `access_profiles*`, `audit_reports*`,
`main.rs`, `bin/`) from the worker/lifecycle/sandbox/egress base modules.
Nothing in the base modules may reference `crate::api` or `crate::connect`
(not even in tests or comments that would fail to compile once the base moves
into `codewire-orchestration-core`).
"""

from __future__ import annotations

from .shared import *

ORCH_SRC = "crates/codewire-orchestration/src/"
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
UPWARD_REF = re.compile(r"\bcrate::(?:api|connect)\b")


def is_base_source(path: str) -> bool:
    return path.startswith(ORCH_SRC) and path.endswith(".rs") and not TOP_LAYER.search(path)


def violations(path: str, text: str) -> list[str]:
    if not is_base_source(path):
        return []
    failures: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        match = UPWARD_REF.search(line)
        if match:
            failures.append(
                f"{path}:{lineno}: base orchestration module references {match.group(0)}; "
                f"keep api/connect references inside the top layer (infra#1534)"
            )
    return failures


def self_test() -> list[str]:
    failures: list[str] = []

    def expect(condition: object, message: str) -> None:
        if not condition:
            failures.append(f"orchestration layer boundary self-test: {message}")

    base = "crates/codewire-orchestration/src/worker/example.rs"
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
        "/// Calls [`crate::api::ApiState`].",
    ):
        expect(len(violations(base, bad)) == 1, f"base upward ref admitted: {bad!r}")
    for ok in (
        "use crate::quota::OrgQuota;",
        "use crate::daemon_rpc::cluster_daemon_endpoint;",
        "use crate::network_policies::EnvironmentPolicyView;",
    ):
        expect(not violations(base, ok), f"valid base ref refused: {ok!r}")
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
    paths = sorted(path for path in git_source_files() if is_base_source(path))
    failures: list[str] = []
    for path in paths:
        failures.extend(violations(path, read_text(path)))
    if report("orchestration layer boundary", failures):
        return 1
    print(f"orchestration layer boundary: OK ({len(paths)} base Rust files)")
    return 0
