#!/usr/bin/env python3
"""Fail-closed release preflight gate for cw-metal-worker and pod-runtime image pins.

Verifies that neither `cw-metal-worker` nor `pod-runtime` source inputs have
changed on `main` since the commit that last updated each pin:
  - deployments/k8s/metal-worker/kustomization.yaml  (metal_worker_image)
  - deployments/k8s/orchestration/pod-runtime-image.digest  (pod_runtime_image)

Input closures are resolved directly from `scripts/ci/plan/artifact-graph.json`,
workspace `Cargo.toml` manifests, and `Cargo.lock` at the candidate commit so
this check runs offline in well under a second and stays aligned with CI's
artifact planner.

Deadlock avoidance for `pod-runtime`: `deploy-dev.yaml` builds `pod-runtime`
with `LOCAL_RUNTIME_NO_BUILD=1`, which skips building and signing the image
whenever any Linux runtime part (`SIDE_PARTS["linux"]` in
`scripts/ci/release/local_runtime_parts.py`) has a cache miss. Only
`cli-release.yaml` (on a `vX.Y.Z` release tag) populates newly changed
runtime-part recipes in the cache, so `pod-runtime` staleness is deferred when
at least one Linux runtime-part recipe has changed since the latest semver
release tag strictly before the candidate commit (falling back to `pin_commit`
when no prior release tag exists). This prevents a deadlock when an older
`pod-runtime` pin PR merges after a runtime-part recipe change.
`cw-metal-worker` and invalid/unpinned digests always fail closed.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from collections import deque
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
RELEASE_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")
METAL_WORKER_PLACEHOLDER = "git.example.com/codewire/metal-worker"
METAL_WORKER_PIN_RE = re.compile(
    r"^images:\n  - name: " + re.escape(METAL_WORKER_PLACEHOLDER) + r"\n    digest: (\S+)\n",
    re.MULTILINE,
)
ARTIFACT_GRAPH_PATH = "scripts/ci/plan/artifact-graph.json"
LOCAL_RUNTIME_PARTS_PATH = "scripts/ci/release/local_runtime_parts.py"
LOCAL_RUNTIME_SOURCES_PATH = "scripts/ci/release/local-runtime-sources.json"


class PinCheckError(RuntimeError):
    """Unrecoverable repository or pin-format error (fails closed)."""


@dataclass(frozen=True)
class RuntimePinSpec:
    name: str
    pin_path: str
    artifact: str


RUNTIME_PINS: tuple[RuntimePinSpec, ...] = (
    RuntimePinSpec(
        name="cw-metal-worker",
        pin_path="deployments/k8s/metal-worker/kustomization.yaml",
        artifact="metal_worker_image",
    ),
    RuntimePinSpec(
        name="pod-runtime",
        pin_path="deployments/k8s/orchestration/pod-runtime-image.digest",
        artifact="pod_runtime_image",
    ),
)


def _git(root: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise PinCheckError(f"git {' '.join(args)} failed: {completed.stderr.strip()}")
    return completed.stdout


def _git_show_optional(root: Path, commit: str, path: str) -> str | None:
    completed = subprocess.run(
        ["git", "-C", str(root), "show", f"{commit}:{path}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return None
    return completed.stdout


def _git_show_bytes_optional(root: Path, commit: str, path: str) -> bytes | None:
    completed = subprocess.run(
        ["git", "-C", str(root), "show", f"{commit}:{path}"],
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        return None
    return completed.stdout


def _eval_static_ast(node: ast.AST, env: dict[str, Any]) -> Any:
    """Evaluate constant literal expressions (plus tuple/list concatenation) without executing code."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Tuple):
        return tuple(_eval_static_ast(elt, env) for elt in node.elts)
    if isinstance(node, ast.List):
        return [_eval_static_ast(elt, env) for elt in node.elts]
    if isinstance(node, ast.Dict):
        out: dict[Any, Any] = {}
        for key, val in zip(node.keys, node.values):
            if key is None:
                raise ValueError("dict unpacking unsupported")
            out[_eval_static_ast(key, env)] = _eval_static_ast(val, env)
        return out
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_static_ast(node.left, env)
        right = _eval_static_ast(node.right, env)
        if type(left) is type(right) and isinstance(left, (tuple, list, str)):
            return left + right
    raise ValueError(f"unsupported AST node {type(node).__name__}")


def _load_linux_runtime_parts_spec(
    root: Path, commit: str, *, strict: bool
) -> tuple[tuple[str, ...], dict[str, Any]] | None:
    src = _git_show_optional(root, commit, LOCAL_RUNTIME_PARTS_PATH)
    if src is None:
        return None
    try:
        tree = ast.parse(src, filename=LOCAL_RUNTIME_PARTS_PATH)
    except SyntaxError as exc:
        if strict:
            raise PinCheckError(
                f"failed to parse {LOCAL_RUNTIME_PARTS_PATH} at {commit[:12]}: {exc}"
            ) from exc
        return None

    env: dict[str, Any] = {}
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            name = stmt.targets[0].id
            try:
                env[name] = _eval_static_ast(stmt.value, env)
            except ValueError:
                continue

    side_parts = env.get("SIDE_PARTS")
    parts = env.get("PARTS")
    if (
        not isinstance(side_parts, dict)
        or not isinstance(side_parts.get("linux"), (tuple, list))
        or not isinstance(parts, dict)
    ):
        if strict:
            raise PinCheckError(
                f"could not extract Linux SIDE_PARTS/PARTS from {LOCAL_RUNTIME_PARTS_PATH} at {commit[:12]}"
            )
        return None
    linux_parts = tuple(str(name) for name in side_parts["linux"])
    return linux_parts, parts


def _compute_linux_part_recipes(
    root: Path, commit: str, *, strict: bool
) -> dict[str, str] | None:
    spec = _load_linux_runtime_parts_spec(root, commit, strict=strict)
    if spec is None:
        return None
    linux_parts, parts = spec
    pins_raw = _git_show_optional(root, commit, LOCAL_RUNTIME_SOURCES_PATH)
    if pins_raw is None:
        if strict:
            raise PinCheckError(
                f"{LOCAL_RUNTIME_SOURCES_PATH} not found at {commit[:12]}"
            )
        return None
    try:
        pins_doc = json.loads(pins_raw)
    except json.JSONDecodeError as exc:
        if strict:
            raise PinCheckError(
                f"invalid JSON in {LOCAL_RUNTIME_SOURCES_PATH} at {commit[:12]}: {exc}"
            ) from exc
        return None

    recipes: dict[str, str] = {}
    for part_name in linux_parts:
        shape = parts.get(part_name)
        if not isinstance(shape, dict):
            if strict:
                raise PinCheckError(
                    f"Linux runtime part {part_name!r} missing from PARTS at {commit[:12]}"
                )
            continue
        selected: dict[str, Any] = {}
        missing_input = False
        for pin_path in shape.get("pins") or ():
            value: Any = pins_doc
            for key in pin_path:
                if not isinstance(value, dict) or key not in value:
                    missing_input = True
                    break
                value = value[key]
            if missing_input:
                break
            selected[".".join(pin_path)] = value
        if missing_input:
            if strict:
                raise PinCheckError(
                    f"runtime part {part_name!r} references missing pin at {commit[:12]}"
                )
            continue

        files: dict[str, str] = {}
        for rel in shape.get("files") or ():
            blob = _git_show_bytes_optional(root, commit, rel)
            if blob is None:
                missing_input = True
                break
            files[rel] = hashlib.sha256(blob).hexdigest()
        if missing_input:
            if strict:
                raise PinCheckError(
                    f"runtime part {part_name!r} references missing file at {commit[:12]}"
                )
            continue

        for tree_prefix in shape.get("trees") or ():
            tree_arg = tree_prefix.rstrip("/")
            tree_out = _git(root, "ls-tree", "-r", "--name-only", commit, "--", tree_arg)
            tree_paths = sorted(line for line in tree_out.splitlines() if line.strip())
            if not tree_paths:
                missing_input = True
                break
            for rel in tree_paths:
                blob = _git_show_bytes_optional(root, commit, rel)
                if blob is None:
                    missing_input = True
                    break
                files[rel] = hashlib.sha256(blob).hexdigest()
            if missing_input:
                break
        if missing_input:
            if strict:
                raise PinCheckError(
                    f"runtime part {part_name!r} references missing tree at {commit[:12]}"
                )
            continue

        inputs: dict[str, Any] = {
            "part": part_name,
            "files": files,
            "pins": selected,
            "host": None,
        }
        if "arch" in shape:
            inputs["arch"] = shape["arch"]
        if "signing" in shape:
            inputs["signing"] = shape["signing"]
        canonical = (
            json.dumps(inputs, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        ).encode("utf-8")
        recipes[part_name] = hashlib.sha256(canonical).hexdigest()
    return recipes


def _latest_release_tag_commit(root: Path, commit: str) -> str | None:
    """Return the commit of the newest semver release tag strictly before `commit`."""
    out = _git(root, "tag", "--merged", commit, "--sort=-v:refname", "v*")
    for tag in out.splitlines():
        tag = tag.strip()
        if not RELEASE_TAG_RE.fullmatch(tag):
            continue
        tag_commit = _git(root, "rev-list", "-n", "1", f"refs/tags/{tag}").strip()
        if SHA_RE.fullmatch(tag_commit) and tag_commit != commit:
            return tag_commit
    return None


def _changed_linux_runtime_parts(
    root: Path, pin_commit: str, commit: str
) -> tuple[str, ...]:
    """Return Linux runtime part names whose recipe changed since the last release (or pin_commit)."""
    new_recipes = _compute_linux_part_recipes(root, commit, strict=True)
    if new_recipes is None:
        return ()
    baseline_commit = _latest_release_tag_commit(root, commit) or pin_commit
    old_recipes = _compute_linux_part_recipes(root, baseline_commit, strict=False)
    if old_recipes is None:
        return tuple(new_recipes.keys())
    return tuple(
        part_name
        for part_name, new_digest in new_recipes.items()
        if old_recipes.get(part_name) != new_digest
    )


def _parse_metal_worker_pin(text: str, pin_path: str) -> str:
    if "images:" not in text:
        raise PinCheckError(f"{pin_path} pins no cw-metal-worker digest (runtime-pin-invalid)")
    matches = METAL_WORKER_PIN_RE.findall(text)
    after = text[text.index("images:") :]
    entry = after.split("\n\n", 1)[0]
    if (
        len(matches) != 1
        or text.count("images:") != 1
        or len(re.findall(r"^  - ", entry, re.MULTILINE)) != 1
    ):
        raise PinCheckError(
            f"{pin_path} must hold exactly one images entry for {METAL_WORKER_PLACEHOLDER} (runtime-pin-invalid)"
        )
    digest = matches[0]
    if not DIGEST_RE.fullmatch(digest):
        raise PinCheckError(
            f"{pin_path} pins {digest!r}, not a sha256 digest (runtime-pin-invalid)"
        )
    return digest


def _parse_pod_runtime_pin(text: str, pin_path: str) -> str:
    lines = text.split("\n")
    if len(lines) != 2 or lines[1] != "":
        raise PinCheckError(f"{pin_path} must be exactly one line (runtime-pin-invalid)")
    digest = lines[0]
    if not DIGEST_RE.fullmatch(digest):
        raise PinCheckError(
            f"{pin_path} pins {digest!r}, not a sha256 digest (runtime-pin-invalid)"
        )
    return digest


def parse_pin_digest(spec: RuntimePinSpec, text: str) -> str:
    if spec.name == "cw-metal-worker":
        return _parse_metal_worker_pin(text, spec.pin_path)
    return _parse_pod_runtime_pin(text, spec.pin_path)


def _match_glob(path: str, pattern: str) -> bool:
    """Match a POSIX relative path against an artifact-graph glob pattern."""
    if pattern.endswith("/**"):
        prefix = pattern[:-3]
        return path == prefix or path.startswith(prefix + "/")
    if "**" in pattern:
        regex_parts = []
        for part in pattern.split("**"):
            regex_parts.append(re.escape(part).replace(r"\*", "[^/]*"))
        return re.fullmatch(".*".join(regex_parts), path) is not None
    return fnmatch.fnmatchcase(path, pattern)


def _collect_dep_names(table: Any) -> set[str]:
    names: set[str] = set()
    if not isinstance(table, dict):
        return names
    for key, val in table.items():
        if isinstance(val, dict) and isinstance(val.get("package"), str):
            names.add(val["package"])
        else:
            names.add(key)
    return names


class WorkspaceGraph:
    """Cached workspace Cargo package graph at a single commit."""

    def __init__(self, root: Path, commit: str) -> None:
        self.root = root
        self.commit = commit
        self._pkg_dir: dict[str, str] = {}
        self._pkg_deps: dict[str, set[str]] = {}
        self._loaded = False

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        root_toml_text = _git_show_optional(self.root, self.commit, "Cargo.toml")
        if root_toml_text is None:
            return
        root_toml = tomllib.loads(root_toml_text)
        workspace = root_toml.get("workspace")
        if not isinstance(workspace, dict):
            return
        member_patterns = workspace.get("members") or []
        exclude_patterns = workspace.get("exclude") or []
        all_files = _git(self.root, "ls-tree", "-r", "--name-only", self.commit).splitlines()
        member_manifests: list[str] = []
        for path in all_files:
            if not path.endswith("/Cargo.toml") and path != "Cargo.toml":
                continue
            member_dir = "" if path == "Cargo.toml" else path[: -len("/Cargo.toml")]
            if not any(_match_glob(member_dir, pat) for pat in member_patterns):
                continue
            if any(_match_glob(member_dir, pat) for pat in exclude_patterns):
                continue
            member_manifests.append(path)

        for manifest_path in member_manifests:
            text = _git_show_optional(self.root, self.commit, manifest_path)
            if text is None:
                continue
            data = tomllib.loads(text)
            pkg = data.get("package")
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                continue
            pkg_name = pkg["name"]
            member_dir = "" if manifest_path == "Cargo.toml" else manifest_path[: -len("/Cargo.toml")]
            deps = set()
            deps |= _collect_dep_names(data.get("dependencies"))
            deps |= _collect_dep_names(data.get("build-dependencies"))
            targets = data.get("target")
            if isinstance(targets, dict):
                for target_cfg in targets.values():
                    if isinstance(target_cfg, dict):
                        deps |= _collect_dep_names(target_cfg.get("dependencies"))
                        deps |= _collect_dep_names(target_cfg.get("build-dependencies"))
            self._pkg_dir[pkg_name] = member_dir
            self._pkg_deps[pkg_name] = deps

    def transitive_closure(self, root_package: str) -> tuple[set[str], set[str]]:
        """Return (package_names, crate_dirs) reachable from `root_package`."""
        self._ensure_loaded()
        if root_package not in self._pkg_dir:
            raise PinCheckError(
                f"workspace package {root_package!r} not found in Cargo.toml at {self.commit[:12]}"
            )
        seen_pkgs: set[str] = set()
        dirs: set[str] = set()
        queue: deque[str] = deque([root_package])
        while queue:
            pkg = queue.popleft()
            if pkg in seen_pkgs:
                continue
            seen_pkgs.add(pkg)
            crate_dir = self._pkg_dir.get(pkg)
            if crate_dir is not None:
                dirs.add(crate_dir)
            for dep in self._pkg_deps.get(pkg, ()):
                if dep in self._pkg_dir and dep not in seen_pkgs:
                    queue.append(dep)
        return seen_pkgs, dirs


def _lockfile_closure(lock_text: str, root_package: str) -> dict[tuple[str, str], tuple[str, str]]:
    """Return {(name, version): (source, checksum)} reachable from `root_package` in Cargo.lock."""
    data = tomllib.loads(lock_text)
    packages = data.get("package") or []
    by_name: dict[str, list[dict[str, Any]]] = {}
    for pkg in packages:
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            by_name.setdefault(pkg["name"], []).append(pkg)

    closure: dict[tuple[str, str], tuple[str, str]] = {}
    queue: deque[dict[str, Any]] = deque(by_name.get(root_package, ()))
    while queue:
        pkg = queue.popleft()
        name = str(pkg.get("name", ""))
        version = str(pkg.get("version", ""))
        key = (name, version)
        if key in closure:
            continue
        source = str(pkg.get("source", ""))
        checksum = str(pkg.get("checksum", ""))
        closure[key] = (source, checksum)
        for dep_ref in pkg.get("dependencies") or ():
            if not isinstance(dep_ref, str):
                continue
            parts = dep_ref.split()
            dep_name = parts[0]
            dep_ver = parts[1] if len(parts) >= 2 and not parts[1].startswith("(") else None
            for cand in by_name.get(dep_name, ()):
                if dep_ver is None or cand.get("version") == dep_ver:
                    cand_key = (str(cand.get("name", "")), str(cand.get("version", "")))
                    if cand_key not in closure:
                        queue.append(cand)
    return closure


@dataclass
class ResolvedArtifactInputs:
    input_globs: list[str]
    crate_dirs: set[str]
    exclude_files: set[str]
    rust_packages: list[str]


def _resolve_artifact_inputs(
    graph: dict[str, Any],
    artifact_name: str,
    workspace: WorkspaceGraph,
) -> ResolvedArtifactInputs:
    artifacts = graph.get("artifacts")
    if not isinstance(artifacts, dict) or artifact_name not in artifacts:
        raise PinCheckError(
            f"artifact {artifact_name!r} missing from {ARTIFACT_GRAPH_PATH}"
        )

    input_globs: list[str] = []
    crate_dirs: set[str] = set()
    exclude_files: set[str] = set()
    rust_packages: list[str] = []
    visited: set[str] = set()

    def visit(name: str) -> None:
        if name in visited:
            return
        visited.add(name)
        node = artifacts.get(name)
        if not isinstance(node, dict):
            raise PinCheckError(f"artifact dependency {name!r} missing from {ARTIFACT_GRAPH_PATH}")
        kind = node.get("kind")
        if kind == "composite":
            for dep in node.get("dependencies") or ():
                visit(dep)
            for pat in node.get("inputs") or ():
                input_globs.append(pat)
        elif kind == "rust-package":
            pkg_name = node.get("package")
            if not isinstance(pkg_name, str):
                raise PinCheckError(f"rust-package {name!r} missing package name")
            rust_packages.append(pkg_name)
            pkgs, dirs = workspace.transitive_closure(pkg_name)
            crate_dirs.update(dirs)
            for pat in node.get("explicit_inputs") or ():
                input_globs.append(pat)
            pkg_inputs = node.get("package_inputs") or {}
            if isinstance(pkg_inputs, dict):
                for dep_pkg, pats in pkg_inputs.items():
                    if dep_pkg in pkgs:
                        for pat in pats:
                            input_globs.append(pat)
            for excl in node.get("exclude_files") or ():
                exclude_files.add(excl)
        elif kind == "file-set":
            for pat in node.get("inputs") or ():
                input_globs.append(pat)
        else:
            raise PinCheckError(f"unsupported artifact kind {kind!r} for {name!r}")

    visit(artifact_name)
    return ResolvedArtifactInputs(
        input_globs=input_globs,
        crate_dirs=crate_dirs,
        exclude_files=exclude_files,
        rust_packages=rust_packages,
    )


def _matches_crate_source(path: str, crate_dirs: set[str]) -> bool:
    for crate_dir in crate_dirs:
        if not crate_dir:
            continue
        prefix = crate_dir.rstrip("/") + "/"
        if not path.startswith(prefix):
            continue
        rel = path[len(prefix) :]
        # Integration test directories never compile into release binaries.
        if rel == "tests" or rel.startswith("tests/"):
            return False
        return True
    return False


def _find_changed_inputs(
    root: Path,
    pin_commit: str,
    commit: str,
    resolved: ResolvedArtifactInputs,
) -> list[str]:
    changed_files = [
        line
        for line in _git(root, "diff", "--name-only", f"{pin_commit}..{commit}").splitlines()
        if line.strip()
    ]
    matched: list[str] = []
    lock_changed = False
    for path in changed_files:
        norm = PurePosixPath(path).as_posix()
        if norm in resolved.exclude_files:
            continue
        if norm == "Cargo.lock":
            lock_changed = True
            continue
        if _matches_crate_source(norm, resolved.crate_dirs) or any(
            _match_glob(norm, pat) for pat in resolved.input_globs
        ):
            matched.append(norm)

    if lock_changed and resolved.rust_packages:
        old_lock = _git_show_optional(root, pin_commit, "Cargo.lock")
        new_lock = _git_show_optional(root, commit, "Cargo.lock")
        if old_lock is None or new_lock is None:
            matched.append("Cargo.lock")
        else:
            for pkg in resolved.rust_packages:
                if _lockfile_closure(old_lock, pkg) != _lockfile_closure(new_lock, pkg):
                    matched.append(f"Cargo.lock ({pkg} dependency closure)")
    return matched


@dataclass(frozen=True)
class PinCheckResult:
    spec: RuntimePinSpec
    digest: str
    pin_commit: str
    changed_inputs: tuple[str, ...]
    deferred_runtime_parts: tuple[str, ...] = ()

    @property
    def is_stale(self) -> bool:
        return bool(self.changed_inputs) and not self.deferred_runtime_parts

    @property
    def is_deferred(self) -> bool:
        return bool(self.changed_inputs) and bool(self.deferred_runtime_parts)


def check_runtime_pins(root: Path, commit: str) -> list[PinCheckResult]:
    if not SHA_RE.fullmatch(commit):
        raise PinCheckError(f"commit must be a 40-char lowercase hex SHA: {commit!r}")
    graph_text = _git_show_optional(root, commit, ARTIFACT_GRAPH_PATH)
    if graph_text is None:
        raise PinCheckError(f"{ARTIFACT_GRAPH_PATH} not found at {commit[:12]}")
    graph = json.loads(graph_text)
    workspace = WorkspaceGraph(root, commit)

    results: list[PinCheckResult] = []
    for spec in RUNTIME_PINS:
        pin_text = _git_show_optional(root, commit, spec.pin_path)
        if pin_text is None:
            raise PinCheckError(f"{spec.pin_path} not found at {commit[:12]} (runtime-pin-invalid)")
        digest = parse_pin_digest(spec, pin_text)
        pin_commit = _git(root, "log", "-n", "1", "--format=%H", commit, "--", spec.pin_path).strip()
        if not SHA_RE.fullmatch(pin_commit):
            raise PinCheckError(
                f"could not determine pin commit for {spec.pin_path} at {commit[:12]}"
            )
        if pin_commit == commit:
            results.append(PinCheckResult(spec, digest, pin_commit, ()))
            continue
        resolved = _resolve_artifact_inputs(graph, spec.artifact, workspace)
        changed = _find_changed_inputs(root, pin_commit, commit, resolved)
        deferred_parts: tuple[str, ...] = ()
        if spec.name == "pod-runtime" and changed:
            deferred_parts = _changed_linux_runtime_parts(root, pin_commit, commit)
        results.append(PinCheckResult(spec, digest, pin_commit, tuple(changed), deferred_parts))
    return results


def _format_changed_summary(changed: tuple[str, ...]) -> str:
    shown = list(changed[:5])
    extra = len(changed) - len(shown)
    summary = ", ".join(shown)
    if extra > 0:
        summary += f" (+{extra} more)"
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--root", type=Path, required=True, help="Git repository root")
    parser.add_argument("--commit", required=True, help="Full 40-char candidate commit SHA")
    parser.add_argument(
        "--allow-stale",
        action="store_true",
        help="Warn instead of failing when runtime image pins lag source inputs",
    )
    args = parser.parse_args(argv)

    try:
        results = check_runtime_pins(args.root, args.commit)
    except (PinCheckError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        print(f"runtime-pins: FAIL: {exc}", file=sys.stderr)
        return 1

    stale = [r for r in results if r.is_stale]
    deferred = [r for r in results if r.is_deferred]
    if not stale:
        summary = ", ".join(f"{r.spec.name}={r.digest[7:19]}" for r in results)
        if deferred:
            notes = "; ".join(
                f"{r.spec.name} refresh deferred pending uncached runtime-part recipe(s): "
                + ", ".join(r.deferred_runtime_parts)
                for r in deferred
            )
            print(f"runtime-pins: OK: {summary} at {args.commit[:12]} ({notes})")
        else:
            print(f"runtime-pins: OK: {summary} fresh at {args.commit[:12]}")
        return 0

    lines = []
    for item in stale:
        lines.append(
            f"  - {item.spec.name} ({item.spec.pin_path} pinned {item.digest[7:19]} at {item.pin_commit[:12]}): "
            f"inputs changed since pin: {_format_changed_summary(item.changed_inputs)}"
        )
    detail = "\n".join(lines)
    if args.allow_stale:
        print(
            f"runtime-pins: WARN: proceeding with stale runtime image pins (--allow-stale-runtime-pins) at {args.commit[:12]}:\n{detail}",
            file=sys.stderr,
        )
        return 0

    print(
        f"runtime-pins: FAIL: stale runtime image pins at {args.commit[:12]} (runtime-pin-stale):\n"
        f"{detail}\n"
        f"Land the pending cw-metal-worker / pod-runtime image pin PRs first, or pass --allow-stale-runtime-pins if explicitly approved.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
