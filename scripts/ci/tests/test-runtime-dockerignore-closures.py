#!/usr/bin/env python3
"""Verify BuildKit .dockerignore crate closures for runtime images (#6989).

services.Dockerfile, mesh.Dockerfile, and apps/dashboard/Dockerfile exclude
internal files of workspace crates outside their transitive Cargo dependency
closures so unrelated edits (e.g. dashboard-only hotfixes or orchestration-only
PRs) hit BuildKit's cached compile layers instead of rebuilding unrelated
services.

This test dynamically derives each image's transitive Cargo closure from the
workspace manifests, simulates BuildKit's .dockerignore matching rules over the
tracked repository tree, and proves:
  1. Every tracked file in every crate inside the image's closure is included.
  2. Every explicit Cargo target root ([lib], [[bin]], [[example]], [[test]],
     [[bench]], build.rs, Cargo.toml) of every excluded workspace crate is
     included, while non-root internal files are excluded.
  3. Every Dockerfile COPY source path is included.
  4. Materializing the matched files into a temporary directory and running
     `cargo metadata --no-deps --locked --offline --format-version 1` exits 0
     and yields the exact same package target set as the full workspace.
  5. apps/dashboard/Dockerfile.dockerignore is tracked in artifact-graph.json.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def _pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate one Moby/BuildKit .dockerignore pattern to a full-path regex."""
    pattern = posixpath.normpath(pattern.strip())
    if pattern.startswith("./"):
        pattern = pattern[2:]
    regex = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                # '**' matches zero or more path segments.
                if i + 2 < n and pattern[i + 2] == "/":
                    regex.append("(?:.*/)?")
                    i += 3
                else:
                    regex.append(".*")
                    i += 2
            else:
                regex.append("[^/]*")
                i += 1
        elif ch == "?":
            regex.append("[^/]")
            i += 1
        else:
            regex.append(re.escape(ch))
            i += 1
    # In Moby patternmatcher, a pattern matching a directory also matches every
    # descendant path under that directory.
    regex.append("(?:/.*)?$")
    return re.compile("".join(regex))


def parse_dockerignore(path: Path) -> list[tuple[bool, re.Pattern[str]]]:
    rules: list[tuple[bool, re.Pattern[str]]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pat = line[1:].strip() if negated else line
        if not pat:
            continue
        rules.append((negated, _pattern_to_regex(pat)))
    return rules


def is_included(rel_path: str, rules: list[tuple[bool, re.Pattern[str]]]) -> bool:
    ignored = False
    for negated, regex in rules:
        if regex.match(rel_path):
            ignored = not negated
    return not ignored


def tracked_files() -> list[str]:
    raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    return sorted(os.fsdecode(entry) for entry in raw.split(b"\0") if entry)


def transitive_crate_closure(roots: list[str], *, include_dev_for: tuple[str, ...] = ()) -> set[str]:
    ws = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    ws_deps = ws.get("dependencies", {})
    seen: set[str] = set()
    pending = list(roots)
    while pending:
        crate_dir = pending.pop()
        if crate_dir in seen:
            continue
        seen.add(crate_dir)
        manifest = tomllib.loads((ROOT / crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
        tables = [manifest.get("dependencies", {}), manifest.get("build-dependencies", {})]
        if crate_dir in include_dev_for:
            tables.append(manifest.get("dev-dependencies", {}))
        for target_cfg in manifest.get("target", {}).values():
            tables += [target_cfg.get("dependencies", {}), target_cfg.get("build-dependencies", {})]
            if crate_dir in include_dev_for:
                tables.append(target_cfg.get("dev-dependencies", {}))
        for table in tables:
            for name, spec in table.items():
                if not isinstance(spec, dict):
                    continue
                if spec.get("workspace") is True:
                    shared = ws_deps.get(name)
                    if isinstance(shared, dict) and "path" in shared:
                        pending.append(posixpath.normpath(shared["path"]))
                elif "path" in spec:
                    pending.append(posixpath.normpath(posixpath.join(crate_dir, spec["path"])))
    return {p for p in seen if p.startswith("crates/")}


def expected_target_roots(crate_dir: str, all_files: set[str]) -> set[str]:
    """Every Cargo manifest/build/target root path Cargo requires for crate_dir."""
    manifest_path = f"{crate_dir}/Cargo.toml"
    manifest = tomllib.loads((ROOT / manifest_path).read_text(encoding="utf-8"))
    roots = {manifest_path}
    pkg = manifest.get("package", {})
    build = pkg.get("build")
    if isinstance(build, str):
        roots.add(posixpath.normpath(f"{crate_dir}/{build}"))
    elif build is not False and f"{crate_dir}/build.rs" in all_files:
        roots.add(f"{crate_dir}/build.rs")
    if "lib" in manifest and isinstance(manifest["lib"].get("path"), str):
        roots.add(posixpath.normpath(f"{crate_dir}/{manifest['lib']['path']}"))
    elif f"{crate_dir}/src/lib.rs" in all_files:
        roots.add(f"{crate_dir}/src/lib.rs")
    if f"{crate_dir}/src/main.rs" in all_files:
        roots.add(f"{crate_dir}/src/main.rs")
    for kind in ("bin", "example", "test", "bench"):
        for entry in manifest.get(kind, []):
            if isinstance(entry.get("path"), str):
                roots.add(posixpath.normpath(f"{crate_dir}/{entry['path']}"))
    # Implicit top-level target discovery in src/bin, examples, tests, benches.
    for target_dir in ("src/bin/", "examples/", "tests/", "benches/"):
        prefix = f"{crate_dir}/{target_dir}"
        for path in all_files:
            if not path.startswith(prefix):
                continue
            tail = path[len(prefix) :]
            head, sep, leaf = tail.partition("/")
            if (not sep and tail.endswith(".rs")) or (sep and head and leaf == "main.rs"):
                roots.add(path)
    return {p for p in roots if p in all_files}


def main() -> int:
    all_files = tracked_files()
    all_files_set = set(all_files)
    ws = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    workspace_crates = sorted(m for m in ws["members"] if m.startswith("crates/"))

    full_meta_raw = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--locked", "--offline", "--format-version", "1"],
        cwd=ROOT,
    )
    full_pkgs = {
        pkg["name"]: sorted(target["name"] for target in pkg["targets"])
        for pkg in json.loads(full_meta_raw)["packages"]
    }

    cases = [
        (
            "services",
            ROOT / "deployments/docker/services.Dockerfile.dockerignore",
            transitive_crate_closure(
                [
                    "crates/codewire-idp",
                    "crates/codewire-orchestration",
                    "crates/codewire-billing",
                    "crates/codewire-coordinator",
                    "crates/codewire-server-core",
                    "crates/codewire-udp-relay",
                    "crates/codewire-credential-service",
                    "crates/codewire-kvm-device-plugin",
                    "crates/codewire-derp",
                    "crates/codewire-credential-broker",
                ],
                include_dev_for=("crates/codewire-credential-service",),
            ),
            [
                "Cargo.toml",
                "Cargo.lock",
                "third_party/sqlx-sqlite-unused/Cargo.toml",
                "crates/codewire-credential-broker/src/ssh_agent/askpass.sh",
                "proto/codewire/admin/v1/admin.proto",
                "libs/daemon-proto/buf.yaml",
            ],
            [
                "crates/codewire-dashboard-web/src/routes/credentials.rs",
                "crates/codewire-dashboard-web/templates/settings-credentials.html",
                "crates/codewire-cli/src/commands/mod.rs",
                "crates/codewire-desktop/Cargo.toml",
            ],
        ),
        (
            "mesh",
            ROOT / "deployments/docker/mesh.Dockerfile.dockerignore",
            transitive_crate_closure(["crates/codewire-mesh"]),
            [
                "Cargo.toml",
                "Cargo.lock",
                "third_party/sqlx-sqlite-unused/Cargo.toml",
                "proto/codewire/admin/v1/admin.proto",
            ],
            [
                "crates/codewire-dashboard-web/src/routes/credentials.rs",
                "crates/codewire-orchestration-worker/src/worker/create/direct_warm.rs",
                "crates/codewire-desktop/Cargo.toml",
            ],
        ),
        (
            "dashboard",
            ROOT / "apps/dashboard/Dockerfile.dockerignore",
            transitive_crate_closure(["crates/codewire-dashboard-web"]),
            [
                "Cargo.toml",
                "Cargo.lock",
                "LICENSE",
                "third_party/sqlx-sqlite-unused/Cargo.toml",
                "proto/codewire/admin/v1/admin.proto",
                "libs/daemon-proto/buf.yaml",
                "packages/codewire-design/styles.css",
                "apps/cli/install.sh",
                "apps/cli/install.ps1",
                "apps/dashboard/Dockerfile",
                "apps/dashboard/runtime-inventory.json",
                "apps/docs/zola/build.sh",
                "libs/sdk-examples/quickstart/go/main.go",
                "crates/codewire/examples/quickstart.rs",
                "crates/codewire-dashboard-web/assets/LICENSE-HTMX",
                "crates/codewire-dashboard-web/vendor/umami-3.5.0/LICENSE",
            ],
            [
                "crates/codewire-orchestration-worker/src/worker/create/direct_warm.rs",
                "crates/codewire-billing/src/api.rs",
                "crates/codewire-mesh/src/server.rs",
                "crates/codewire-desktop/Cargo.toml",
            ],
        ),
    ]

    for name, ignore_file, closure, must_have, must_not_have in cases:
        assert ignore_file.is_file(), f"{name}: missing {ignore_file}"
        rules = parse_dockerignore(ignore_file)
        included = [path for path in all_files if is_included(path, rules)]
        included_set = set(included)

        # 1. Every file inside the transitive Cargo closure must be included.
        for crate_dir in sorted(closure):
            prefix = crate_dir + "/"
            missing = [p for p in all_files if p.startswith(prefix) and p not in included_set]
            assert not missing, (
                f"{name}: {ignore_file.relative_to(ROOT)} excludes closure crate {crate_dir} "
                f"files (e.g. {missing[:5]})"
            )

        # 2. Every workspace crate outside the closure must keep all Cargo target roots.
        for crate_dir in workspace_crates:
            if crate_dir in closure:
                continue
            roots = expected_target_roots(crate_dir, all_files_set)
            missing_roots = sorted(roots - included_set)
            assert not missing_roots, (
                f"{name}: {ignore_file.relative_to(ROOT)} excludes required Cargo target root(s) "
                f"for {crate_dir}: {missing_roots}"
            )

        # 3. Explicit Dockerfile assets present and unrelated internals excluded.
        for path in must_have:
            assert path in all_files_set, f"{name}: test fixture path missing in repo: {path}"
            assert path in included_set, f"{name}: missing required Dockerfile input {path}"
        for path in must_not_have:
            if path in all_files_set:
                assert path not in included_set, f"{name}: unrelated file leaked into context: {path}"

        # 4. Cargo metadata must parse the filtered workspace identically.
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for rel in included:
                src = ROOT / rel
                dst = td_path / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                if src.is_symlink():
                    os.symlink(os.readlink(src), dst)
                else:
                    shutil.copy2(src, dst)
            ctx_meta_raw = subprocess.check_output(
                ["cargo", "metadata", "--no-deps", "--locked", "--offline", "--format-version", "1"],
                cwd=td_path,
            )
            ctx_pkgs = {
                pkg["name"]: sorted(target["name"] for target in pkg["targets"])
                for pkg in json.loads(ctx_meta_raw)["packages"]
            }
            assert ctx_pkgs == full_pkgs, f"{name}: cargo metadata targets differ in filtered context"

        print(
            f"[test-runtime-dockerignore-closures] {name}: OK "
            f"({len(included)}/{len(all_files)} files, {len(closure)} closure crates)"
        )

    # 5. artifact-graph.json tracks apps/dashboard/Dockerfile.dockerignore.
    graph = json.loads((ROOT / "scripts/ci/plan/artifact-graph.json").read_text(encoding="utf-8"))
    dash_inputs = graph["artifacts"]["dashboard_image"]["inputs"]
    assert "apps/dashboard/Dockerfile.dockerignore" in dash_inputs, (
        "artifact-graph.json dashboard_image.inputs must include apps/dashboard/Dockerfile.dockerignore"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
