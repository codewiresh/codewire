#!/usr/bin/env python3
"""Trusted, no-network artifact impact planner for Codewire CI.

The planner resolves Rust package closures plus migrated file-set and composite
artifacts. Nodes without a trusted resolver remain unclassified and fail closed.
"""

from __future__ import annotations

import argparse
import bisect
import fnmatch
import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from collections import deque
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

try:
    import tomllib
except ModuleNotFoundError as exc:  # pragma: no cover - Codewire uses Python 3.11+
    raise SystemExit("Python 3.11 or newer is required") from exc


BASELINE_SCHEMA = "codewire.ci-baseline/v1"
PLAN_SCHEMA = "codewire.ci-plan/v1"
SUPPORT_CANDIDATE_SCHEMA = "codewire.ci-published-support-candidate/v1"
DEPLOYED_SOURCE_CANDIDATE_SCHEMA = "codewire.ci-deployed-source-candidate/v1"
MAX_ARCHIVE_MEMBERS = 30_000
MAX_ARCHIVE_FILE_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 512 * 1024 * 1024
MAX_BASELINE_CANDIDATE_BYTES = 1024 * 1024
MAX_CARGO_PACKAGES = 512
METADATA_TIMEOUT_SECONDS = 90
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
LOCK_REF_RE = re.compile(r"^(?P<name>\S+?)(?:\s+(?P<version>\S+))?(?:\s+\((?P<source>.+)\))?$")
SUPPORT_REPOSITORIES = {
    "base": "ghcr.io/codewiresh/base",
    "workspace": "ghcr.io/codewiresh/workspace",
}


class PlannerError(RuntimeError):
    """A classification input could not be trusted."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _run(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout: int = METADATA_TIMEOUT_SECONDS,
) -> bytes:
    try:
        completed = subprocess.run(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PlannerError(f"command could not run: {argv[0]}: {exc}") from exc
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip()
        raise PlannerError(f"command failed: {' '.join(argv)}: {message[:2000]}")
    return completed.stdout


def git(repository: Path, *args: str) -> str:
    return _run(["git", *args], cwd=repository).decode("utf-8", "strict").strip()


def resolve_commit(repository: Path, revision: str) -> str:
    commit = git(repository, "rev-parse", "--verify", f"{revision}^{{commit}}")
    if not HEX40_RE.fullmatch(commit):
        raise PlannerError(f"Git returned an invalid commit for {revision!r}")
    return commit


def _safe_member_path(name: str) -> str:
    if not name or "\x00" in name or name.startswith("/"):
        raise PlannerError(f"unsafe archive path: {name!r}")
    if "\\" in name:
        raise PlannerError(f"archive path uses a backslash: {name!r}")
    normalized = posixpath.normpath(name)
    if normalized in ("", ".") or normalized == ".." or normalized.startswith("../"):
        raise PlannerError(f"archive path escapes the tree: {name!r}")
    if normalized != name.rstrip("/"):
        raise PlannerError(f"archive path is not normalized: {name!r}")
    return normalized


def _safe_symlink_target(member_name: str, target: str) -> None:
    if not target or "\x00" in target or target.startswith("/") or "\\" in target:
        raise PlannerError(f"unsafe symlink target at {member_name!r}: {target!r}")
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(member_name), target))
    if resolved == ".." or resolved.startswith("../"):
        raise PlannerError(f"symlink escapes the tree at {member_name!r}: {target!r}")


CARGO_CONFIG_NAMES = frozenset({"config", "config.toml", "credentials", "credentials.toml"})


def _reject_cargo_config_path(name: str, parts: tuple[str, ...], *, is_symlink: bool) -> None:
    if len(parts) >= 2 and parts[-2] == ".cargo" and parts[-1] in CARGO_CONFIG_NAMES:
        raise PlannerError(f"candidate tree supplies Cargo configuration: {name}")
    if is_symlink and parts and parts[-1] == ".cargo":
        raise PlannerError(f"candidate tree supplies Cargo configuration: {name}")


def safe_extract_tar(
    stream: Any,
    destination: Path,
    *,
    entries: dict[str, "IndexedPath"] | None = None,
) -> None:
    """Extract a streamed Git archive without trusting archive paths or types.

    When `entries` is provided, record IndexedPath hashes while streaming so
    callers can build a TreeIndex without re-walking and re-reading every file.
    """

    destination.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    member_count = 0
    total_bytes = 0
    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        for member in archive:
            member_count += 1
            if member_count > MAX_ARCHIVE_MEMBERS:
                raise PlannerError("archive contains too many members")
            name = _safe_member_path(member.name)
            if name in seen:
                raise PlannerError(f"archive contains duplicate path: {name}")
            seen.add(name)
            parts = PurePosixPath(name).parts
            _reject_cargo_config_path(name, parts, is_symlink=member.issym())
            target = destination.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)

            if member.isdir():
                target.mkdir(exist_ok=True)
                continue
            if member.issym():
                _safe_symlink_target(name, member.linkname)
                os.symlink(member.linkname, target)
                if entries is not None:
                    entries[name] = IndexedPath(
                        name, "symlink", 0o777, sha256_bytes(member.linkname.encode())
                    )
                continue
            if member.islnk() or member.isdev() or member.isfifo():
                raise PlannerError(f"unsupported archive member type: {name}")
            if not member.isfile():
                raise PlannerError(f"unknown archive member type: {name}")
            if member.size < 0 or member.size > MAX_ARCHIVE_FILE_BYTES:
                raise PlannerError(f"archive file exceeds size limit: {name}")
            total_bytes += member.size
            if total_bytes > MAX_ARCHIVE_TOTAL_BYTES:
                raise PlannerError("archive exceeds total size limit")
            source = archive.extractfile(member)
            if source is None:
                raise PlannerError(f"archive file has no content: {name}")
            digest = hashlib.sha256() if entries is not None else None
            with target.open("xb") as output:
                remaining = member.size
                while remaining:
                    chunk = source.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise PlannerError(f"archive file ended early: {name}")
                    output.write(chunk)
                    if digest is not None:
                        digest.update(chunk)
                    remaining -= len(chunk)
            mode = member.mode & 0o777
            target.chmod(mode)
            if digest is not None and entries is not None:
                entries[name] = IndexedPath(name, "file", mode, digest.hexdigest())


def export_git_tree(
    repository: Path,
    commit: str,
    destination: Path,
    paths: list[str] | None = None,
    *,
    return_index: bool = False,
) -> "TreeIndex | None":
    """Extract `commit`'s tree, or only `paths` of it, into `destination`."""
    try:
        process = subprocess.Popen(
            ["git", "archive", "--format=tar", commit, *(["--", *paths] if paths else [])],
            cwd=repository,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise PlannerError(f"git archive could not start: {exc}") from exc
    assert process.stdout is not None
    entries: dict[str, IndexedPath] | None = {} if return_index else None
    try:
        safe_extract_tar(process.stdout, destination, entries=entries)
    except BaseException:
        process.kill()
        process.communicate()
        raise
    # Streaming tar readers may stop after the end-of-archive records while
    # Git still has record padding to write. Drain both pipes before closing
    # stdout so the producer cannot receive SIGPIPE on an otherwise valid tree.
    _, stderr = process.communicate()
    if process.returncode != 0:
        raise PlannerError(f"git archive failed: {stderr.decode('utf-8', 'replace')[:2000]}")
    if entries is not None:
        root_resolved = destination.resolve()
        for entry in entries.values():
            if entry.kind == "symlink":
                resolved = (destination / entry.path).resolve(strict=False)
                if root_resolved != resolved and root_resolved not in resolved.parents:
                    raise PlannerError(f"symlink escapes exported tree: {entry.path}")
        return TreeIndex(destination, _precomputed_entries=entries)
    validate_exported_tree(destination)
    return None


POLICY_GRAPH = "scripts/ci/plan/artifact-graph.json"
POLICY_TOOLCHAIN = "rust-toolchain.toml"


def export_policy_tree(repository: Path, commit: str, destination: Path) -> None:
    """Extract only what the trusted policy is read for: its artifact graph, the
    graph's policy files and the toolchain pin. The whole tree cost a third of
    the planner's time (codewire#5311). A listed file that is absent or not a
    regular file is still refused, by policy_hash."""
    try:
        graph = json.loads(_run(["git", "show", f"{commit}:{POLICY_GRAPH}"], cwd=repository))
    except (PlannerError, json.JSONDecodeError) as exc:
        raise PlannerError(f"trusted artifact graph could not be read: {exc}") from exc
    listed = graph.get("policy_files", []) if isinstance(graph, dict) else []
    wanted = sorted({POLICY_GRAPH, POLICY_TOOLCHAIN, *(p for p in listed if isinstance(p, str))})
    present = _run(["git", "ls-tree", "-r", "--name-only", commit, "--", *wanted], cwd=repository)
    export_git_tree(repository, commit, destination, present.decode().splitlines())


def validate_exported_tree(root: Path) -> None:
    root_resolved = root.resolve()
    count = 0
    total = 0
    cargo_config: str | None = None
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        for name in [*dirs, *files]:
            count += 1
            if count > MAX_ARCHIVE_MEMBERS:
                raise PlannerError("exported tree contains too many paths")
            path = Path(directory, name)
            relative = path.relative_to(root).as_posix()
            is_symlink = path.is_symlink()
            parts = PurePosixPath(relative).parts
            if cargo_config is None:
                try:
                    _reject_cargo_config_path(relative, parts, is_symlink=is_symlink)
                except PlannerError:
                    cargo_config = relative
            if is_symlink:
                _safe_symlink_target(relative, os.readlink(path))
                resolved = path.resolve(strict=False)
                if root_resolved != resolved and root_resolved not in resolved.parents:
                    raise PlannerError(f"symlink escapes exported tree: {relative}")
            elif path.is_file():
                size = path.stat().st_size
                if size > MAX_ARCHIVE_FILE_BYTES:
                    raise PlannerError(f"exported file exceeds size limit: {relative}")
                total += size
                if total > MAX_ARCHIVE_TOTAL_BYTES:
                    raise PlannerError("exported tree exceeds total size limit")
    if cargo_config is not None:
        raise PlannerError(f"candidate tree supplies Cargo configuration: {cargo_config}")


# Rust test-only sources (#3194, #8904). Two classes of files compile into test
# builds alone, so no shipped binary or image depends on them, and artifact
# fingerprints leave them out. Both proofs are syntactic and fail closed:
#
# 1. Test-only `src/` modules:
#    - every declaration of the module in its parent (`mod name;` or an inline
#      `mod name { ... }`) carries `#[cfg(test)]` or `#[cfg(all(test, ...))]`,
#      or the parent module is itself test-only (including crates that have
#      both `src/lib.rs` and `src/main.rs`, where at least one root declares
#      the module test-only and neither declares it unconditionally);
#    - a `#[path]` declaration counts only when it carries the same cfg (and
#      the declarer is not in `TEST_BINARY_PACKAGE_DIRECTORIES`);
#    - no `include*!` macro names the file.
#
# 2. Rust package integration test directories (`<pkg>/tests/**`):
#    - `<pkg>/Cargo.toml` is a valid `[package]` manifest whose `[lib]`,
#      `[[bin]]`, `[[example]]`, `[[bench]]`, and `package.build` do not point
#      into `tests/`;
#    - `<pkg>` is not in `TEST_BINARY_PACKAGE_DIRECTORIES`;
#    - no production `.rs` file (or any file in `TEST_BINARY_PACKAGE_DIRECTORIES`)
#      reaches the file via `include*!` or a non-test `#[path]` (or any `#[path]`
#      from `TEST_BINARY_PACKAGE_DIRECTORIES`), transitively.
#
# Anything else stays an artifact input.
#
# A package whose test binary ships in an image is the exception: the Kind
# services image carries codewire-credential-service's `--lib` test binary
# (deployments/docker/services.Dockerfile), so its test modules and anything
# they reach via `#[path]` / `include*!` remain inputs.
# test_planner.py keeps this list equal to the image builds that ship one.
TEST_BINARY_PACKAGE_DIRECTORIES = ("crates/codewire-credential-service",)
RUST_MOD_DECLARATION_RE = re.compile(
    r"^[ \t]*((?:#\[[^\]\n]*\][ \t]*)*)(?:pub(?:[ \t]*\([^)\n]*\))?[ \t]+)?"
    r"mod[ \t]+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*([;{])",
    re.M,
)
RUST_ATTRIBUTE_RE = re.compile(r"#\[[^\]\n]*\]")
RUST_ATTR_LINE_RE = re.compile(r"(?:#\[[^\]\n]*\][ \t]*)+")
RUST_CFG_RE = re.compile(r"#\[cfg\((.*)\)\]")
RUST_CFG_ALL_RE = re.compile(r"all\((.*)\)")
RUST_PATH_ATTRIBUTE_RE = re.compile(r'^#\[path[ \t]*=[ \t]*"([^"\n]+)"[ \t]*\]$')
RUST_INCLUDE_LITERAL_RE = re.compile(r'include(?:_str|_bytes)?!\s*\([^;]*?"([^"\n]+)"', re.S)


def _cfg_requires_test(attribute: str) -> bool:
    """#[cfg(test)] or #[cfg(all(test, ...))]: compiled only into test builds."""
    match = RUST_CFG_RE.fullmatch(attribute.strip())
    if not match:
        return False
    expression = match.group(1).strip()
    if expression == "test":
        return True
    inner = RUST_CFG_ALL_RE.fullmatch(expression)
    if not inner:
        return False
    depth, part, parts = 0, "", []
    for character in inner.group(1):
        if character == "," and depth == 0:
            parts.append(part)
            part = ""
            continue
        depth += character == "("
        depth -= character == ")"
        part += character
    parts.append(part)
    return any(argument.strip() == "test" for argument in parts)


def _declaration_attributes_from_lines(lines: list[str], line_index: int, inline: str) -> list[str]:
    """The attributes on a declaration: inline, then the lines directly above."""
    attributes = RUST_ATTRIBUTE_RE.findall(inline)
    idx = line_index - 1
    while idx >= 0:
        line = lines[idx].strip()
        # Only a line of attributes alone belongs to this declaration; an
        # attributed item above it (`#[cfg(test)] mod other;`) ends the run.
        if RUST_ATTR_LINE_RE.fullmatch(line):
            attributes.extend(RUST_ATTRIBUTE_RE.findall(line))
            idx -= 1
        elif line.startswith("//"):
            idx -= 1
        else:
            break
    return attributes


def _declaration_attributes(text: str, match: re.Match[str]) -> list[str]:
    """The attributes on a declaration: inline, then the lines directly above."""
    lines = text[: match.start()].split("\n")
    return _declaration_attributes_from_lines(lines, len(lines) - 1, match.group(1))


def _iter_mod_declarations(text: str) -> list[tuple[str, list[str]]]:
    """Return (module_name, attributes) for every mod declaration in `text`.

    Pre-filtering lines containing `mod ` / `mod\\t` avoids running the anchored
    attribute regex on every line of every Rust file in the repository.
    """
    if "mod " not in text and "mod\t" not in text:
        return []
    lines = text.split("\n")
    found: list[tuple[str, list[str]]] = []
    for idx, line in enumerate(lines):
        if "mod " not in line and "mod\t" not in line:
            continue
        match = RUST_MOD_DECLARATION_RE.match(line)
        if match is not None:
            found.append((match.group(2), _declaration_attributes_from_lines(lines, idx, match.group(1))))
    return found


def _module_declarations(text: str) -> dict[str, bool]:
    """Map each non-#[path] declared module name in `text` to whether all of its declarations are test-only."""
    decls: dict[str, bool] = {}
    for name, attributes in _iter_mod_declarations(text):
        if any(RUST_PATH_ATTRIBUTE_RE.fullmatch(attribute) for attribute in attributes):
            continue
        is_test = any(_cfg_requires_test(attribute) for attribute in attributes)
        if name in decls:
            decls[name] = decls[name] and is_test
        else:
            decls[name] = is_test
    return decls


def _declaration_test_only(text: str, name: str) -> bool | None:
    """Whether every non-#[path] declaration of module `name` here is test-only.

    None when the text declares no such module by name.
    """
    return _module_declarations(text).get(name)


def _is_in_test_binary_package(path: str) -> bool:
    return any(
        path == directory or path.startswith(directory + "/")
        for directory in TEST_BINARY_PACKAGE_DIRECTORIES
    )


def _cargo_toml_uses_tests_dir(cargo_toml_text: str | None) -> bool:
    """Fail closed: True if Cargo.toml is not a valid [package] manifest or
    points any non-test target ([lib], [[bin]], [[example]], [[bench]],
    package.build) into `tests/`.
    """
    if cargo_toml_text is None:
        return True
    try:
        document = tomllib.loads(cargo_toml_text)
    except tomllib.TOMLDecodeError:
        return True
    package = document.get("package")
    if not isinstance(package, dict):
        return True

    def _points_to_tests(raw_path: Any) -> bool:
        if not isinstance(raw_path, str):
            return False
        normalized = posixpath.normpath(raw_path)
        return normalized == "tests" or normalized.startswith("tests/")

    if _points_to_tests(package.get("build")):
        return True
    lib = document.get("lib")
    if isinstance(lib, dict) and _points_to_tests(lib.get("path")):
        return True
    for section in ("bin", "example", "bench"):
        entries = document.get(section)
        if isinstance(entries, list):
            for item in entries:
                if isinstance(item, dict) and _points_to_tests(item.get("path")):
                    return True
    return False


def rust_test_only_sources(index: "TreeIndex") -> frozenset[str]:
    """Paths of Rust source and integration-test files that only test builds compile."""
    texts: dict[str, str | None] = {}
    mod_decls: dict[str, dict[str, bool]] = {}

    def text_of(path: str) -> str | None:
        if path not in texts:
            entry = index.entries.get(path)
            if entry is None or entry.kind != "file":
                texts[path] = None
            else:
                try:
                    texts[path] = (index.root / path).read_text(encoding="utf-8")
                except (OSError, UnicodeError):
                    texts[path] = None
        return texts[path]

    def decl_test_only(path: str, name: str) -> bool | None:
        decls = mod_decls.get(path)
        if decls is None:
            decls = _module_declarations(text_of(path) or "")
            mod_decls[path] = decls
        return decls.get(name)

    cargo_package_dirs: set[str] = set()
    by_root: dict[str, list[str]] = {}
    all_rs_paths: list[str] = []
    for path, entry in index.entries.items():
        if entry.kind != "file":
            continue
        if path.endswith("/Cargo.toml"):
            cargo_package_dirs.add(path[: -len("/Cargo.toml")])
        elif path.endswith(".rs"):
            all_rs_paths.append(path)
            if "/src/" in path:
                by_root.setdefault(path[: path.index("/src/") + len("/src")], []).append(path)

    def package_dir_of(path: str) -> str:
        directory = posixpath.dirname(path)
        while directory and directory != ".":
            if directory in cargo_package_dirs:
                return directory
            parent = posixpath.dirname(directory)
            if parent == directory:
                break
            directory = parent
        if "/src/" in path:
            return path[: path.index("/src/")]
        return posixpath.dirname(path)

    # Single pass over every .rs file to record mod declarations, #[path]
    # targets, and include*! targets (including cross-crate references).
    include_refs_by_src: dict[str, list[str]] = {}
    path_refs_by_src: dict[str, list[tuple[str, bool]]] = {}
    all_included: set[str] = set()
    all_path_targets: dict[str, list[tuple[bool, str]]] = {}

    for path in all_rs_paths:
        content = text_of(path) or ""
        if "include" in content:
            pkg_dir = package_dir_of(path)
            inc_targets: list[str] = []
            for literal in RUST_INCLUDE_LITERAL_RE.findall(content):
                # include!("x") is relative to the including file; a
                # concat!(env!("CARGO_MANIFEST_DIR"), "/x") literal to the package.
                base = pkg_dir if literal.startswith("/") else posixpath.dirname(path)
                resolved = posixpath.normpath(posixpath.join(base, literal.lstrip("/")))
                inc_targets.append(resolved)
                all_included.add(resolved)
            if inc_targets:
                include_refs_by_src[path] = inc_targets
        if "mod " in content or "mod\t" in content:
            decls: dict[str, bool] = {}
            path_refs: list[tuple[str, bool]] = []
            exempt_declarer = _is_in_test_binary_package(path)
            for mod_name, attributes in _iter_mod_declarations(content):
                has_path = False
                is_test = any(_cfg_requires_test(other) for other in attributes)
                for attribute in attributes:
                    target = RUST_PATH_ATTRIBUTE_RE.fullmatch(attribute)
                    if target:
                        has_path = True
                        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target.group(1)))
                        path_refs.append((resolved, is_test))
                        all_path_targets.setdefault(resolved, []).append(
                            (is_test and not exempt_declarer, path)
                        )
                if not has_path:
                    decls[mod_name] = decls[mod_name] and is_test if mod_name in decls else is_test
            mod_decls[path] = decls
            if path_refs:
                path_refs_by_src[path] = path_refs
        else:
            mod_decls[path] = {}

    src_test_only: set[str] = set()
    for source_root, sources in by_root.items():
        package = source_root[: -len("/src")]
        if _is_in_test_binary_package(package):
            continue

        def module_files(parts: tuple[str, ...]) -> list[str]:
            if not parts:
                candidates = [f"{source_root}/lib.rs", f"{source_root}/main.rs"]
                return [candidate for candidate in candidates if text_of(candidate) is not None]
            stem = posixpath.join(source_root, *parts)
            candidates = [stem + ".rs", stem + "/mod.rs"]
            existing = [candidate for candidate in candidates if text_of(candidate) is not None]
            return existing if len(existing) == 1 else []

        def parent_decl_test_only(parent: tuple[str, ...], name: str) -> bool | None:
            files = module_files(parent)
            if not files:
                return None
            verdicts = [decl_test_only(parent_file, name) for parent_file in files]
            if False in verdicts:
                return False
            if True in verdicts:
                return True
            return None

        decided: dict[tuple[str, ...], bool] = {}

        def module_test_only(parts: tuple[str, ...], depth: int = 0) -> bool:
            if not parts or depth > 64 or parts[0] == "bin":
                return False
            if parts in decided:
                return decided[parts]
            decided[parts] = False
            parent = parts[:-1]
            verdict = False
            if module_files(parent):
                declared = parent_decl_test_only(parent, parts[-1])
                if declared is True:
                    verdict = True
                elif declared is False:
                    verdict = module_test_only(parent, depth + 1)
            elif len(parts) >= 2 and module_test_only(parent, depth + 1):
                # The parent is an inline module of a test-only module.
                verdict = True
            elif len(parts) >= 2:
                verdict = parent_decl_test_only(parts[:-2], parts[-1]) is True
            decided[parts] = verdict
            return verdict

        def file_test_only_parent(declarer: str) -> bool:
            if not declarer.startswith(source_root + "/"):
                return False
            relative = PurePosixPath(declarer[len(source_root) + 1:])
            if relative.parent.parts == () and relative.name in {"lib.rs", "main.rs"}:
                return False
            parts = relative.parent.parts if relative.name == "mod.rs" else (*relative.parent.parts, relative.stem)
            return module_test_only(tuple(parts))

        def file_test_only(path: str) -> bool:
            if path in all_included:
                return False
            declarations = all_path_targets.get(path, [])
            if declarations and not all(
                test_cfg or file_test_only_parent(declarer) for test_cfg, declarer in declarations
            ):
                return False
            relative = PurePosixPath(path[len(source_root) + 1:])
            parts = relative.parent.parts if relative.name == "mod.rs" else (*relative.parent.parts, relative.stem)
            if relative.parent.parts == () and relative.name in {"lib.rs", "main.rs"}:
                return False
            if module_test_only(tuple(parts)):
                return True
            if not declarations:
                return False
            # Every #[path] declaration is test-only; the file is test-only
            # unless its parent also declares it by name outside a test cfg.
            parent_files = module_files(tuple(parts[:-1]))
            if not parent_files or module_files(tuple(parts)) != [path]:
                return True
            return all(decl_test_only(pf, parts[-1]) is None for pf in parent_files)

        for path in sources:
            if file_test_only(path):
                src_test_only.add(path)

    # Pass 2: Rust package integration test directories (`<pkg>/tests/**`).
    eligible_test_prefixes = tuple(
        f"{pkg}/tests/"
        for pkg in sorted(cargo_package_dirs)
        if not _is_in_test_binary_package(pkg)
        and not _cargo_toml_uses_tests_dir(text_of(f"{pkg}/Cargo.toml"))
    )
    tests_candidates: set[str] = set()
    if eligible_test_prefixes:
        for path, entry in index.entries.items():
            if entry.kind == "file" and path.startswith(eligible_test_prefixes):
                tests_candidates.add(path)

    reachable_tests_paths: set[str] = set()
    if tests_candidates:
        sorted_candidates = sorted(tests_candidates)
        queue: deque[tuple[str, bool]] = deque()
        visited_sources: set[tuple[str, bool]] = set()
        for rs_path in all_rs_paths:
            if rs_path in src_test_only or rs_path in tests_candidates:
                continue
            item = (rs_path, _is_in_test_binary_package(rs_path))
            visited_sources.add(item)
            queue.append(item)

        def mark_reachable(target: str, exempt: bool) -> None:
            if target in tests_candidates and target not in reachable_tests_paths:
                reachable_tests_paths.add(target)
                if target.endswith(".rs"):
                    item = (target, exempt)
                    if item not in visited_sources:
                        visited_sources.add(item)
                        queue.append(item)

        while queue:
            src_file, exempt = queue.popleft()
            for target in include_refs_by_src.get(src_file, ()):
                mark_reachable(target, exempt)
            for target, has_test_cfg in path_refs_by_src.get(src_file, ()):
                if not exempt and has_test_cfg:
                    continue
                mark_reachable(target, exempt)
                if target in tests_candidates and target.endswith(".rs"):
                    # A reachable #[path] module file can declare submodules in
                    # its directory (dir/ for dir/mod.rs, or dir/foo/ for dir/foo.rs).
                    if target.endswith("/mod.rs"):
                        sub_prefix = target[: -len("mod.rs")]
                    else:
                        sub_prefix = target[: -len(".rs")] + "/"
                    lo = bisect.bisect_left(sorted_candidates, sub_prefix)
                    while lo < len(sorted_candidates) and sorted_candidates[lo].startswith(sub_prefix):
                        mark_reachable(sorted_candidates[lo], exempt)
                        lo += 1

    return frozenset(src_test_only | (tests_candidates - reachable_tests_paths))


@dataclass(frozen=True)
class IndexedPath:
    path: str
    kind: str
    mode: int
    sha256: str


class TreeIndex:
    def __init__(
        self,
        root: Path,
        *,
        _precomputed_entries: dict[str, IndexedPath] | None = None,
    ):
        self.root = root
        self.entries: dict[str, IndexedPath] = {}
        self._test_only: frozenset[str] | None = None
        self._matching_cache: dict[str, list[IndexedPath]] = {}
        self._artifact_matching_cache: dict[str, list[IndexedPath]] = {}
        self._lockfile_cache: dict[str, tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]] = {}
        if _precomputed_entries is not None:
            for key in sorted(_precomputed_entries):
                self.entries[key] = _precomputed_entries[key]
        else:
            for directory, dirs, files in os.walk(root, followlinks=False):
                dirs.sort()
                files.sort()
                for name in [*dirs, *files]:
                    full = Path(directory, name)
                    relative = full.relative_to(root).as_posix()
                    info = full.lstat()
                    if stat.S_ISLNK(info.st_mode):
                        self.entries[relative] = IndexedPath(
                            relative, "symlink", info.st_mode & 0o777, sha256_bytes(os.readlink(full).encode())
                        )
                    elif stat.S_ISREG(info.st_mode):
                        digest = hashlib.sha256()
                        with full.open("rb") as source:
                            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                                digest.update(chunk)
                        self.entries[relative] = IndexedPath(relative, "file", info.st_mode & 0o777, digest.hexdigest())
                    elif not stat.S_ISDIR(info.st_mode):
                        raise PlannerError(f"tree contains an unsupported path type: {relative}")
        self._sorted_paths: list[str] = sorted(self.entries)

    def matching(self, pattern: str) -> list[IndexedPath]:
        cached = self._matching_cache.get(pattern)
        if cached is not None:
            return cached
        if pattern.endswith("/**"):
            prefix = pattern[:-3].rstrip("/")
            result: list[IndexedPath] = []
            exact = self.entries.get(prefix)
            if exact is not None:
                result.append(exact)
            dir_prefix = prefix + "/"
            lo = bisect.bisect_left(self._sorted_paths, dir_prefix)
            paths = self._sorted_paths
            while lo < len(paths) and paths[lo].startswith(dir_prefix):
                result.append(self.entries[paths[lo]])
                lo += 1
        elif "*" not in pattern and "?" not in pattern and "[" not in pattern:
            entry = self.entries.get(pattern)
            result = [entry] if entry is not None else []
        elif pattern.startswith("*.") and not any(ch in pattern[2:] for ch in ("*", "?", "[")):
            suffix = pattern[1:]
            result = [entry for path, entry in self.entries.items() if path.endswith(suffix)]
        else:
            result = [entry for path, entry in self.entries.items() if fnmatch.fnmatchcase(path, pattern)]
        self._matching_cache[pattern] = result
        return result

    def test_only_sources(self) -> frozenset[str]:
        if self._test_only is None:
            self._test_only = rust_test_only_sources(self)
        return self._test_only

    def artifact_matching(self, pattern: str) -> list[IndexedPath]:
        """matching, less the Rust test modules no shipped artifact compiles."""
        cached = self._artifact_matching_cache.get(pattern)
        if cached is not None:
            return cached
        excluded = self.test_only_sources()
        result = [entry for entry in self.matching(pattern) if entry.path not in excluded]
        self._artifact_matching_cache[pattern] = result
        return result

    def lockfile_records(
        self, lockfile_relative: str
    ) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
        cached = self._lockfile_cache.get(lockfile_relative)
        if cached is not None:
            return cached
        lockfile = self.root / lockfile_relative
        if not lockfile.is_file():
            raise PlannerError(f"Cargo lockfile is missing: {lockfile_relative}")
        document = tomllib.loads(lockfile.read_text())
        records = document.get("package")
        if not isinstance(records, list):
            raise PlannerError(f"Cargo lockfile has no package records: {lockfile_relative}")
        by_name: dict[str, list[dict[str, Any]]] = {}
        for record in records:
            name = record.get("name")
            if name is not None:
                by_name.setdefault(str(name), []).append(record)
        result = (records, by_name)
        self._lockfile_cache[lockfile_relative] = result
        return result


def isolated_cargo_environment(temp_root: Path, trusted_toolchain: str | None = None) -> dict[str, str]:
    environment = {
        name: os.environ[name]
        for name in ("PATH", "RUSTUP_HOME", "LANG", "LC_ALL", "TMPDIR")
        if name in os.environ
    }
    home = temp_root / "home"
    cargo_home = temp_root / "cargo-home"
    home.mkdir()
    cargo_home.mkdir()
    environment.update(
        {
            "HOME": str(home),
            "CARGO_HOME": str(cargo_home),
            "CARGO_NET_OFFLINE": "true",
            "CARGO_TERM_COLOR": "never",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    if trusted_toolchain:
        environment["RUSTUP_TOOLCHAIN"] = trusted_toolchain
    return environment


def trusted_rust_toolchain(policy_tree: Path) -> str | None:
    declaration = policy_tree / "rust-toolchain.toml"
    if declaration.is_file():
        document = tomllib.loads(declaration.read_text())
        channel = document.get("toolchain", {}).get("channel")
        if not isinstance(channel, str) or not channel:
            raise PlannerError("trusted rust-toolchain.toml has no channel")
        return channel
    environment = {
        name: os.environ[name]
        for name in ("PATH", "RUSTUP_HOME", "HOME", "LANG", "LC_ALL")
        if name in os.environ
    }
    try:
        active = _run(["rustup", "show", "active-toolchain"], cwd=policy_tree, env=environment).decode().split()
    except PlannerError:
        return os.environ.get("RUSTUP_TOOLCHAIN")
    return active[0] if active else None


def cargo_metadata(tree: Path, manifest: Path, cargo_env: dict[str, str]) -> dict[str, Any]:
    output = _run(
        [
            "cargo",
            "metadata",
            "--format-version=1",
            "--locked",
            "--offline",
            "--no-deps",
            "--manifest-path",
            str(manifest),
        ],
        cwd=tree,
        env=cargo_env,
    )
    try:
        result = json.loads(output)
    except json.JSONDecodeError as exc:
        raise PlannerError(f"cargo metadata returned invalid JSON: {exc}") from exc
    if not isinstance(result.get("packages"), list):
        raise PlannerError("cargo metadata omitted packages")
    return result


def relative_to_tree(path: str | Path, tree: Path) -> str:
    try:
        return Path(path).resolve().relative_to(tree.resolve()).as_posix()
    except ValueError as exc:
        raise PlannerError(f"Cargo path escapes exported tree: {path}") from exc


@dataclass
class CargoUniverse:
    packages: dict[str, dict[str, Any]]
    manifests: dict[str, dict[str, Any]]
    package_dirs: set[str]


def discover_cargo_universe(tree: Path, artifact_manifest: str, cargo_env: dict[str, str]) -> CargoUniverse:
    queue = deque(["Cargo.toml", artifact_manifest])
    visited: set[str] = set()
    packages: dict[str, dict[str, Any]] = {}
    manifests: dict[str, dict[str, Any]] = {}
    while queue:
        manifest_relative = posixpath.normpath(queue.popleft())
        if manifest_relative in visited:
            continue
        visited.add(manifest_relative)
        manifest = tree / manifest_relative
        if not manifest.is_file():
            raise PlannerError(f"Cargo manifest is missing: {manifest_relative}")
        metadata = cargo_metadata(tree, manifest, cargo_env)
        manifests[manifest_relative] = metadata
        for package in metadata["packages"]:
            package_manifest = relative_to_tree(package["manifest_path"], tree)
            package_copy = dict(package)
            package_copy["_manifest_relative"] = package_manifest
            package_copy["_directory_relative"] = posixpath.dirname(package_manifest)
            packages[package_manifest] = package_copy
            manifests[package_manifest] = metadata
            if len(packages) > MAX_CARGO_PACKAGES:
                raise PlannerError("Cargo package graph exceeds package limit")
        for package in list(packages.values()):
            for dependency in package.get("dependencies", []):
                dependency_path = dependency.get("path")
                if not dependency_path:
                    continue
                relative_directory = relative_to_tree(dependency_path, tree)
                dependency_manifest = posixpath.join(relative_directory, "Cargo.toml")
                if dependency_manifest not in packages and dependency_manifest not in visited:
                    queue.append(dependency_manifest)
    return CargoUniverse(packages, manifests, {package["_directory_relative"] for package in packages.values()})


def cached_cargo_universe(
    tree: Path,
    artifact_manifest: str,
    trusted_toolchain: str | None,
    cache: dict[str, CargoUniverse] | None,
) -> CargoUniverse:
    if cache is not None and artifact_manifest in cache:
        return cache[artifact_manifest]
    with tempfile.TemporaryDirectory(prefix="codewire-ci-cargo-") as cargo_temp:
        cargo_env = isolated_cargo_environment(Path(cargo_temp), trusted_toolchain)
        universe = discover_cargo_universe(tree, artifact_manifest, cargo_env)
    if cache is not None:
        cache[artifact_manifest] = universe
    return universe


def dependency_kind_is_artifact(
    dependency: dict[str, Any], include_dev: bool = False
) -> bool:
    kinds = {None, "normal", "build"}
    if include_dev:
        kinds.add("dev")
    return dependency.get("kind") in kinds


def resolve_local_dependency(
    dependency: dict[str, Any], universe: CargoUniverse, tree: Path
) -> dict[str, Any] | None:
    dependency_path = dependency.get("path")
    if not dependency_path:
        return None
    manifest = posixpath.join(relative_to_tree(dependency_path, tree), "Cargo.toml")
    return universe.packages.get(manifest)


def cargo_local_closure(
    tree: Path,
    universe: CargoUniverse,
    package_name: str,
    artifact_manifest: str,
    include_dev: bool = False,
) -> list[dict[str, Any]]:
    candidates = [
        package
        for package in universe.packages.values()
        if package.get("name") == package_name
        and (
            package["_manifest_relative"] == artifact_manifest
            or artifact_manifest == "Cargo.toml"
        )
    ]
    if len(candidates) != 1:
        raise PlannerError(f"expected one Cargo package named {package_name}, found {len(candidates)}")
    closure: dict[str, dict[str, Any]] = {}
    queue = deque([candidates[0]])
    while queue:
        package = queue.popleft()
        manifest = package["_manifest_relative"]
        if manifest in closure:
            continue
        closure[manifest] = package
        if len(closure) > MAX_CARGO_PACKAGES:
            raise PlannerError("Cargo dependency closure exceeds package limit")
        for dependency in package.get("dependencies", []):
            if not dependency_kind_is_artifact(dependency, include_dev):
                continue
            local = resolve_local_dependency(dependency, universe, tree)
            if local is not None:
                queue.append(local)
    return [closure[key] for key in sorted(closure)]


def cargo_cache_closure(
    tree: Path, universe: CargoUniverse, spec: dict[str, Any]
) -> list[dict[str, Any]]:
    raw_packages = spec.get("packages")
    package_names: list[str]
    if raw_packages == "workspace":
        metadata = universe.manifests.get(spec["manifest"])
        if not isinstance(metadata, dict):
            raise PlannerError("rust-cache workspace metadata is unavailable")
        workspace_members = metadata.get("workspace_members")
        if not isinstance(workspace_members, list) or not workspace_members:
            raise PlannerError("rust-cache workspace has no members")
        member_ids = {str(value) for value in workspace_members}
        package_names = sorted(
            str(package["name"])
            for package in universe.packages.values()
            if str(package.get("id")) in member_ids
        )
    elif isinstance(raw_packages, list) and raw_packages:
        if not all(isinstance(value, str) and value for value in raw_packages):
            raise PlannerError("rust-cache package names must be non-empty strings")
        package_names = list(raw_packages)
    else:
        raise PlannerError("rust-cache packages must be 'workspace' or a non-empty list")
    if len(package_names) != len(set(package_names)):
        raise PlannerError("rust-cache packages contain a duplicate")

    closure: dict[str, dict[str, Any]] = {}
    include_dev = "dev" in spec["dependency_kinds"]
    for package_name in package_names:
        for package in cargo_local_closure(
            tree, universe, package_name, spec["manifest"], include_dev
        ):
            closure[package["_manifest_relative"]] = package
    return [closure[key] for key in sorted(closure)]


def normalized_dependency(dependency: dict[str, Any], tree: Path) -> dict[str, Any]:
    path = dependency.get("path")
    return {
        "name": dependency.get("name"),
        "source": dependency.get("source"),
        "req": dependency.get("req"),
        "kind": dependency.get("kind") or "normal",
        "rename": dependency.get("rename"),
        "optional": bool(dependency.get("optional")),
        "uses_default_features": bool(dependency.get("uses_default_features")),
        "features": sorted(dependency.get("features") or []),
        "target": dependency.get("target"),
        "path": relative_to_tree(path, tree) if path else None,
    }


def normalized_package(
    package: dict[str, Any], tree: Path, include_dev: bool = False
) -> dict[str, Any]:
    def package_relative_path(value: str | None) -> str | None:
        if not value:
            return None
        path = Path(value)
        if not path.is_absolute():
            path = Path(package["manifest_path"]).parent / path
        return relative_to_tree(path, tree)

    targets = []
    for target in package.get("targets", []):
        kinds = sorted(target.get("kind") or [])
        if any(kind in {"test", "example", "bench"} for kind in kinds):
            continue
        targets.append(
            {
                "name": target.get("name"),
                "kind": kinds,
                "crate_types": sorted(target.get("crate_types") or []),
                "src_path": relative_to_tree(target["src_path"], tree),
                "edition": target.get("edition"),
                "required_features": sorted(target.get("required-features") or []),
            }
        )
    dependencies = [
        normalized_dependency(dependency, tree)
        for dependency in package.get("dependencies", [])
        if dependency_kind_is_artifact(dependency, include_dev)
    ]
    license_file = package.get("license_file")
    readme = package.get("readme")
    return {
        "name": package.get("name"),
        "version": package.get("version"),
        "edition": package.get("edition"),
        "rust_version": package.get("rust_version"),
        "links": package.get("links"),
        "authors": package.get("authors") or [],
        "license": package.get("license"),
        "license_file": package_relative_path(license_file),
        "description": package.get("description"),
        "homepage": package.get("homepage"),
        "documentation": package.get("documentation"),
        "repository": package.get("repository"),
        "readme": package_relative_path(readme),
        "keywords": package.get("keywords") or [],
        "categories": package.get("categories") or [],
        "default_run": package.get("default_run"),
        "metadata": package.get("metadata"),
        "features": {key: sorted(value) for key, value in sorted((package.get("features") or {}).items())},
        "dependencies": sorted(dependencies, key=lambda value: canonical_json(value)),
        "targets": sorted(targets, key=lambda value: canonical_json(value)),
        "manifest": package["_manifest_relative"],
    }


def selected_profiles(tree: Path, names: Iterable[str], artifact_manifest: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    manifests = ["Cargo.toml"]
    if artifact_manifest != "Cargo.toml":
        manifests.append(artifact_manifest)
    for relative in manifests:
        manifest = tree / relative
        if not manifest.is_file():
            continue
        document = tomllib.loads(manifest.read_text())
        profiles = document.get("profile", {})
        for name in names:
            if name in profiles:
                result[f"{relative}:{name}"] = profiles[name]
    return result


def parse_lock_reference(reference: str) -> tuple[str, str | None, str | None]:
    match = LOCK_REF_RE.fullmatch(reference)
    if not match:
        raise PlannerError(f"unsupported Cargo.lock dependency reference: {reference!r}")
    return match.group("name"), match.group("version"), match.group("source")


def lock_record_key(record: dict[str, Any]) -> tuple[str, str, str | None]:
    return str(record["name"]), str(record["version"]), record.get("source")


def resolve_lock_reference(
    reference: str,
    records: list[dict[str, Any]] | dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    name, version, source = parse_lock_reference(reference)
    if isinstance(records, dict):
        candidates = records.get(name, ())
    else:
        candidates = [record for record in records if record.get("name") == name]
    if version is not None:
        candidates = [record for record in candidates if str(record.get("version")) == version]
    if source is not None:
        candidates = [record for record in candidates if record.get("source") == source]
    if len(candidates) != 1:
        raise PlannerError(f"Cargo.lock reference is ambiguous or missing: {reference!r}")
    return candidates[0]


def reachable_lock_records(
    tree: Path,
    lockfile_relative: str,
    closure: list[dict[str, Any]],
    include_dev: bool = False,
    index: TreeIndex | None = None,
) -> list[dict[str, Any]]:
    if index is not None:
        records, records_by_name = index.lockfile_records(lockfile_relative)
    else:
        lockfile = tree / lockfile_relative
        if not lockfile.is_file():
            raise PlannerError(f"Cargo lockfile is missing: {lockfile_relative}")
        document = tomllib.loads(lockfile.read_text())
        records = document.get("package")
        if not isinstance(records, list):
            raise PlannerError(f"Cargo lockfile has no package records: {lockfile_relative}")
        records_by_name = {}
        for record in records:
            rec_name = record.get("name")
            if rec_name is not None:
                records_by_name.setdefault(str(rec_name), []).append(record)
    local_keys = {(str(package["name"]), str(package["version"]), None) for package in closure}
    local_records: dict[tuple[str, str, str | None], dict[str, Any]] = {}
    for record in records:
        key = lock_record_key(record)
        if key in local_keys:
            if key in local_records:
                raise PlannerError(f"duplicate local Cargo.lock record: {key[0]} {key[1]}")
            local_records[key] = record
    missing = local_keys - set(local_records)
    if missing:
        package = sorted(missing)[0]
        raise PlannerError(f"local package is missing from Cargo.lock: {package[0]} {package[1]}")

    queue: deque[dict[str, Any]] = deque()
    for package in closure:
        local_record = local_records[(str(package["name"]), str(package["version"]), None)]
        external_names = {
            str(dependency["name"])
            for dependency in package.get("dependencies", [])
            if dependency_kind_is_artifact(dependency, include_dev)
            and not dependency.get("path")
        }
        for reference in local_record.get("dependencies", []):
            if parse_lock_reference(str(reference))[0] not in external_names:
                continue
            resolved = resolve_lock_reference(str(reference), records_by_name)
            if lock_record_key(resolved) not in local_keys:
                queue.append(resolved)

    reachable: dict[tuple[str, str, str | None], dict[str, Any]] = {}
    while queue:
        record = queue.popleft()
        key = lock_record_key(record)
        if key in reachable or key in local_keys:
            continue
        reachable[key] = record
        if len(reachable) > MAX_CARGO_PACKAGES * 20:
            raise PlannerError("Cargo.lock traversal exceeds record limit")
        for reference in record.get("dependencies", []):
            dependency = resolve_lock_reference(str(reference), records_by_name)
            if lock_record_key(dependency) not in local_keys:
                queue.append(dependency)
    return [
        {
            "name": record["name"],
            "version": str(record["version"]),
            "source": record.get("source"),
            "checksum": record.get("checksum"),
            "dependencies": sorted(str(value) for value in record.get("dependencies", [])),
        }
        for _, record in sorted(reachable.items())
    ]


def indexed_file_record(entry: IndexedPath) -> dict[str, Any]:
    return {"path": entry.path, "kind": entry.kind, "mode": entry.mode, "sha256": entry.sha256}


NON_CLI_MANIFEST_KEEP = frozenset({"Cargo.toml", "build.rs", "src/lib.rs", "src/main.rs"})
NON_CLI_TARGET_ROOT_DIRS = ("src/bin/", "examples/", "tests/", "benches/")


def normalized_excluded_crates(spec: dict[str, Any], artifact_kind: str) -> list[str]:
    raw = spec.get("exclude_non_cli_crates")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise PlannerError(f"{artifact_kind} exclude_non_cli_crates must be a list")
    crates: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not entry:
            raise PlannerError(f"{artifact_kind} excluded crate must be a non-empty string")
        if "\x00" in entry or "\\" in entry or entry.startswith("/") or any(c in entry for c in "*?["):
            raise PlannerError(f"unsafe {artifact_kind} excluded crate: {entry!r}")
        normalized = posixpath.normpath(entry)
        if normalized in ("", ".", "..") or normalized.startswith("../") or normalized != entry:
            raise PlannerError(f"non-normalized {artifact_kind} excluded crate: {entry!r}")
        crates.append(normalized)
    if len(crates) != len(set(crates)):
        raise PlannerError(f"{artifact_kind} exclude_non_cli_crates contains a duplicate")
    return crates


def normalized_excluded_files(spec: dict[str, Any], artifact_kind: str) -> list[str]:
    raw = spec.get("exclude_files")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise PlannerError(f"{artifact_kind} exclude_files must be a list")
    paths: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not entry:
            raise PlannerError(f"{artifact_kind} excluded file must be a non-empty string")
        if "\x00" in entry or "\\" in entry or entry.startswith("/") or any(c in entry for c in "*?["):
            raise PlannerError(f"unsafe {artifact_kind} excluded file: {entry!r}")
        normalized = posixpath.normpath(entry)
        if normalized in ("", ".", "..") or normalized.startswith("../") or normalized != entry:
            raise PlannerError(f"non-normalized {artifact_kind} excluded file: {entry!r}")
        paths.append(normalized)
    if len(paths) != len(set(paths)):
        raise PlannerError(f"{artifact_kind} exclude_files contains a duplicate")
    return paths


def is_excluded_non_cli_source(path: str, excluded_crates: Iterable[str]) -> bool:
    for crate in excluded_crates:
        prefix = crate + "/"
        if not path.startswith(prefix):
            continue
        if crate == "crates/codewire-desktop":
            return True
        relative = path[len(prefix) :]
        if relative in NON_CLI_MANIFEST_KEEP:
            return False
        for target_dir in NON_CLI_TARGET_ROOT_DIRS:
            if relative.startswith(target_dir):
                tail = relative[len(target_dir) :]
                head, sep, leaf = tail.partition("/")
                if not sep and tail.endswith(".rs"):
                    return False
                if sep and head and leaf == "main.rs":
                    return False
                break
        return True
    return False


def add_pattern_entries(
    index: TreeIndex,
    pattern: str,
    destination: dict[str, dict[str, Any]],
    *,
    artifact: bool = False,
    excluded_crates: Iterable[str] = (),
) -> None:
    excluded = tuple(excluded_crates)
    for entry in (index.artifact_matching(pattern) if artifact else index.matching(pattern)):
        if excluded and is_excluded_non_cli_source(entry.path, excluded):
            continue
        destination[entry.path] = indexed_file_record(entry)


def normalized_input_patterns(spec: dict[str, Any], artifact_kind: str) -> list[str]:
    raw_patterns = spec.get("inputs")
    if not isinstance(raw_patterns, list) or not raw_patterns:
        raise PlannerError(f"{artifact_kind} inputs must be a non-empty list")
    patterns: list[str] = []
    for raw_pattern in raw_patterns:
        if not isinstance(raw_pattern, str) or not raw_pattern:
            raise PlannerError(f"{artifact_kind} input pattern must be a non-empty string")
        if "\x00" in raw_pattern or "\\" in raw_pattern or raw_pattern.startswith("/"):
            raise PlannerError(f"unsafe {artifact_kind} input pattern: {raw_pattern!r}")
        normalized = posixpath.normpath(raw_pattern)
        if (
            normalized in ("", ".", "..")
            or normalized.startswith("../")
            or normalized != raw_pattern
        ):
            raise PlannerError(f"non-normalized {artifact_kind} input pattern: {raw_pattern!r}")
        patterns.append(normalized)
    if len(patterns) != len(set(patterns)):
        raise PlannerError(f"{artifact_kind} input patterns contain a duplicate")
    return patterns


@dataclass
class ArtifactFingerprint:
    fingerprint: str
    document: dict[str, Any]


def file_set_fingerprint(
    tree: Path,
    spec: dict[str, Any],
    index: TreeIndex | None = None,
    *,
    artifact_kind: str = "file-set",
) -> ArtifactFingerprint:
    allowed_fields = {"kind", "inputs", "exclude_non_cli_crates", "exclude_files"}
    unexpected = sorted(set(spec) - allowed_fields)
    if unexpected:
        raise PlannerError(f"{artifact_kind} has unsupported fields: {unexpected}")
    patterns = normalized_input_patterns(spec, artifact_kind)
    excluded_crates = normalized_excluded_crates(spec, artifact_kind)
    excluded_files = normalized_excluded_files(spec, artifact_kind)
    excluded_file_set = set(excluded_files)
    tree_index = index or TreeIndex(tree)
    files: dict[str, dict[str, Any]] = {}
    for pattern in patterns:
        if not tree_index.matching(pattern):
            raise PlannerError(f"{artifact_kind} input pattern matched no files: {pattern}")
        for entry in tree_index.artifact_matching(pattern):
            if entry.kind != "file":
                raise PlannerError(f"{artifact_kind} input is not a regular file: {entry.path}")
            if excluded_crates and is_excluded_non_cli_source(entry.path, excluded_crates):
                continue
            if entry.path in excluded_file_set:
                continue
            files[entry.path] = indexed_file_record(entry)
    document: dict[str, Any] = {
        "patterns": patterns,
        "files": [files[path] for path in sorted(files)],
    }
    if excluded_crates:
        document["exclude_non_cli_crates"] = excluded_crates
    if excluded_files:
        document["exclude_files"] = excluded_files
    return ArtifactFingerprint(sha256_bytes(canonical_json(document)), document)


@dataclass
class RustFingerprint:
    fingerprint: str
    document: dict[str, Any]
    closure_manifests: set[str]
    closure_directories: set[str]
    all_package_directories: set[str]


def rust_fingerprint(
    tree: Path,
    spec: dict[str, Any],
    trusted_toolchain: str | None = None,
    index: TreeIndex | None = None,
    cargo_universes: dict[str, CargoUniverse] | None = None,
) -> RustFingerprint:
    universe = cached_cargo_universe(
        tree, spec["manifest"], trusted_toolchain, cargo_universes
    )
    closure = cargo_local_closure(tree, universe, spec["package"], spec["manifest"])
    tree_index = index or TreeIndex(tree)
    files: dict[str, dict[str, Any]] = {}
    for package in closure:
        directory = package["_directory_relative"]
        source_prefix = posixpath.join(directory, "src") if directory else "src"
        add_pattern_entries(tree_index, source_prefix + "/**", files, artifact=True)
        for target in package.get("targets", []):
            kinds = set(target.get("kind") or [])
            if kinds & {"test", "example", "bench"}:
                continue
            target_path = relative_to_tree(target["src_path"], tree)
            if target_path in tree_index.entries:
                files[target_path] = indexed_file_record(tree_index.entries[target_path])
        build_rs = posixpath.join(directory, "build.rs") if directory else "build.rs"
        if build_rs in tree_index.entries:
            files[build_rs] = indexed_file_record(tree_index.entries[build_rs])
        for pattern in spec.get("package_inputs", {}).get(package["name"], []):
            add_pattern_entries(tree_index, pattern, files, artifact=True)
    excluded_crates = normalized_excluded_crates(spec, "rust-package")
    excluded_files = normalized_excluded_files(spec, "rust-package")
    for pattern in spec.get("explicit_inputs", []):
        add_pattern_entries(
            tree_index,
            pattern,
            files,
            artifact=True,
            excluded_crates=excluded_crates,
        )
    for excluded_path in excluded_files:
        files.pop(excluded_path, None)

    document = {
        "package": spec["package"],
        "manifest": spec["manifest"],
        "release_targets": list(spec.get("release_targets", [])),
        "profiles": selected_profiles(tree, spec.get("profiles", []), spec["manifest"]),
        "packages": [normalized_package(package, tree) for package in closure],
        "lock_records": reachable_lock_records(tree, spec["lockfile"], closure, index=tree_index),
        "files": [files[key] for key in sorted(files)],
    }
    if excluded_files:
        document["exclude_files"] = excluded_files
    return RustFingerprint(
        sha256_bytes(canonical_json(document)),
        document,
        {package["_manifest_relative"] for package in closure},
        {package["_directory_relative"] for package in closure},
        universe.package_dirs,
    )


def rust_cache_fingerprint(
    tree: Path,
    spec: dict[str, Any],
    trusted_toolchain: str | None = None,
    index: TreeIndex | None = None,
    cargo_universes: dict[str, CargoUniverse] | None = None,
) -> RustFingerprint:
    allowed_fields = {
        "kind",
        "manifest",
        "packages",
        "lockfile",
        "profiles",
        "targets",
        "features",
        "dependency_kinds",
        "runner_pool",
        "warm_mode",
        "max_bytes",
        "compatibility_inputs",
        "tool_inputs",
    }
    unexpected = sorted(set(spec) - allowed_fields)
    if unexpected:
        raise PlannerError(f"rust-cache has unsupported fields: {unexpected}")
    for key in ("manifest", "lockfile", "runner_pool", "warm_mode"):
        if not isinstance(spec.get(key), str) or not spec[key]:
            raise PlannerError(f"rust-cache {key} must be a non-empty string")
    max_bytes = spec.get("max_bytes")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise PlannerError("rust-cache max_bytes must be a positive integer")
    for key in ("profiles", "targets", "features", "dependency_kinds"):
        value = spec.get(key)
        if not isinstance(value, list) or not value or not all(
            isinstance(item, str) and item for item in value
        ):
            raise PlannerError(f"rust-cache {key} must be a non-empty string list")
        if len(value) != len(set(value)):
            raise PlannerError(f"rust-cache {key} contains a duplicate")
    dependency_kinds = spec["dependency_kinds"]
    if not set(dependency_kinds) <= {"normal", "build", "dev"}:
        raise PlannerError("rust-cache dependency_kinds contains an invalid kind")
    if not {"normal", "build"} <= set(dependency_kinds):
        raise PlannerError("rust-cache dependency_kinds must include normal and build")
    tool_inputs = spec.get("tool_inputs")
    if not isinstance(tool_inputs, dict) or not tool_inputs:
        raise PlannerError("rust-cache tool_inputs must be a non-empty object")
    if not all(
        isinstance(key, str) and key and isinstance(value, str) and value
        for key, value in tool_inputs.items()
    ):
        raise PlannerError("rust-cache tool_inputs must contain non-empty string pairs")

    universe = cached_cargo_universe(
        tree, spec["manifest"], trusted_toolchain, cargo_universes
    )
    closure = cargo_cache_closure(tree, universe, spec)
    tree_index = index or TreeIndex(tree)
    compatibility_files: dict[str, dict[str, Any]] = {}
    raw_inputs = spec.get("compatibility_inputs", [])
    if not isinstance(raw_inputs, list) or not all(
        isinstance(value, str) and value for value in raw_inputs
    ):
        raise PlannerError("rust-cache compatibility_inputs must be a string list")
    for pattern in raw_inputs:
        matches = tree_index.matching(pattern)
        if not matches:
            raise PlannerError(
                f"rust-cache compatibility input matched no files: {pattern}"
            )
        for entry in matches:
            if entry.kind != "file":
                raise PlannerError(
                    f"rust-cache compatibility input is not a regular file: {entry.path}"
                )
            compatibility_files[entry.path] = indexed_file_record(entry)

    include_dev = "dev" in dependency_kinds
    document = {
        "manifest": spec["manifest"],
        "packages_requested": spec["packages"],
        "profiles_requested": list(spec["profiles"]),
        "profiles": selected_profiles(tree, spec["profiles"], spec["manifest"]),
        "targets": list(spec["targets"]),
        "features": list(spec["features"]),
        "dependency_kinds": list(dependency_kinds),
        "runner_pool": spec["runner_pool"],
        "warm_mode": spec["warm_mode"],
        "max_bytes": max_bytes,
        "tool_inputs": {key: tool_inputs[key] for key in sorted(tool_inputs)},
        "packages": [
            normalized_package(package, tree, include_dev) for package in closure
        ],
        "lock_records": reachable_lock_records(
            tree, spec["lockfile"], closure, include_dev, index=tree_index
        ),
        "compatibility_files": [
            compatibility_files[key] for key in sorted(compatibility_files)
        ],
        "rust_toolchain": trusted_toolchain,
    }
    fingerprint = sha256_bytes(canonical_json(document))
    return RustFingerprint(
        fingerprint,
        document,
        {package["_manifest_relative"] for package in closure},
        {package["_directory_relative"] for package in closure},
        universe.package_dirs,
    )


def composite_dependencies(spec: dict[str, Any]) -> list[str]:
    allowed_fields = {"kind", "dependencies", "inputs", "exclude_non_cli_crates", "exclude_files"}
    unexpected = sorted(set(spec) - allowed_fields)
    if unexpected:
        raise PlannerError(f"composite has unsupported fields: {unexpected}")
    raw_dependencies = spec.get("dependencies")
    if not isinstance(raw_dependencies, list) or not raw_dependencies:
        raise PlannerError("composite dependencies must be a non-empty list")
    if not all(isinstance(value, str) and value for value in raw_dependencies):
        raise PlannerError("composite dependency names must be non-empty strings")
    if len(raw_dependencies) != len(set(raw_dependencies)):
        raise PlannerError("composite dependencies contain a duplicate")
    return list(raw_dependencies)


def artifact_fingerprint(
    name: str,
    tree: Path,
    graph: dict[str, Any],
    trusted_toolchain: str | None,
    tree_index: TreeIndex,
    cache: dict[str, ArtifactFingerprint | RustFingerprint],
    resolving: list[str] | None = None,
    cargo_universes: dict[str, CargoUniverse] | None = None,
) -> ArtifactFingerprint | RustFingerprint:
    if name in cache:
        return cache[name]
    path = list(resolving or [])
    if name in path:
        raise PlannerError(f"artifact dependency cycle: {' -> '.join([*path, name])}")
    spec = graph.get("artifacts", {}).get(name)
    if not isinstance(spec, dict):
        raise PlannerError(f"artifact dependency is missing: {name}")
    kind = spec.get("kind")
    if kind == "rust-package":
        result: ArtifactFingerprint | RustFingerprint = rust_fingerprint(
            tree, spec, trusted_toolchain, tree_index, cargo_universes
        )
    elif kind == "rust-cache":
        result = rust_cache_fingerprint(
            tree, spec, trusted_toolchain, tree_index, cargo_universes
        )
    elif kind == "file-set":
        result = file_set_fingerprint(tree, spec, tree_index)
    elif kind == "composite":
        dependencies = composite_dependencies(spec)
        own_spec: dict[str, Any] = {"kind": "file-set", "inputs": spec.get("inputs")}
        if "exclude_non_cli_crates" in spec:
            own_spec["exclude_non_cli_crates"] = spec["exclude_non_cli_crates"]
        if "exclude_files" in spec:
            own_spec["exclude_files"] = spec["exclude_files"]
        own = file_set_fingerprint(
            tree,
            own_spec,
            tree_index,
            artifact_kind="composite",
        )
        dependency_records = []
        for dependency in dependencies:
            resolved = artifact_fingerprint(
                dependency,
                tree,
                graph,
                trusted_toolchain,
                tree_index,
                cache,
                [*path, name],
                cargo_universes,
            )
            dependency_records.append(
                {"artifact": dependency, "fingerprint": resolved.fingerprint}
            )
        document = {
            "dependencies": dependency_records,
            "inputs": own.document,
        }
        result = ArtifactFingerprint(sha256_bytes(canonical_json(document)), document)
    elif kind == "unmigrated":
        raise PlannerError("artifact resolver has not migrated to the canonical graph")
    else:
        raise PlannerError(f"unsupported artifact kind: {kind}")
    cache[name] = result
    return result


def changed_paths(repository: Path, baseline: str, head: str) -> list[str]:
    output = _run(
        ["git", "diff", "--name-status", "-z", "--find-renames", baseline, head, "--"],
        cwd=repository,
    )
    fields = output.decode("utf-8", "surrogateescape").split("\x00")
    paths: set[str] = set()
    index = 0
    while index < len(fields) and fields[index]:
        status_code = fields[index]
        index += 1
        path_count = 2 if status_code.startswith(("R", "C")) else 1
        if index + path_count > len(fields):
            raise PlannerError("git diff returned malformed name-status output")
        for path in fields[index : index + path_count]:
            paths.add(_safe_member_path(path))
        index += path_count
    return sorted(paths)


def component_changes(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    explanations: list[str] = []
    for component in sorted(set(before) | set(after)):
        if before.get(component) != after.get(component):
            explanations.append(f"{component} fingerprint changed")
    return explanations or ["artifact fingerprint changed"]


def path_under(path: str, directory: str) -> bool:
    if not directory:
        return "/" not in path
    return path == directory or path.startswith(directory.rstrip("/") + "/")


def trusted_non_artifact_inputs(graph: dict[str, Any]) -> list[str]:
    patterns = graph.get("non_artifact_inputs")
    if not isinstance(patterns, list) or not patterns:
        raise PlannerError("trusted artifact graph omits non_artifact_inputs")
    if not all(isinstance(pattern, str) and pattern for pattern in patterns):
        raise PlannerError("non_artifact_inputs must contain non-empty strings")
    if len(patterns) != len(set(patterns)):
        raise PlannerError("non_artifact_inputs contains a duplicate")
    for pattern in patterns:
        if (
            "\x00" in pattern
            or "\\" in pattern
            or pattern.startswith("/")
            or posixpath.normpath(pattern) != pattern
            or pattern == ".."
            or pattern.startswith("../")
        ):
            raise PlannerError(
                f"non_artifact_inputs contains an unsafe pattern: {pattern!r}"
            )
    return list(patterns)


def has_unknown_reachable_path(
    paths: Iterable[str],
    before: RustFingerprint,
    after: RustFingerprint,
    known_artifact_directories: set[str],
    known_non_rust_artifact_inputs: Iterable[str],
    non_artifact_inputs: Iterable[str],
    exact_head_policy_paths: set[str],
    test_only_paths: frozenset[str] = frozenset(),
) -> str | None:
    closure_dirs = before.closure_directories | after.closure_directories
    all_package_dirs = before.all_package_directories | after.all_package_directories
    analyzed = {
        record["path"] for record in before.document["files"] + after.document["files"]
    }
    analyzed |= before.closure_manifests | after.closure_manifests
    known_root_inputs = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml"}
    # Roots no Rust package compiles from. A file under one is a Rust input
    # only when the graph lists it (package_inputs, explicit_inputs or a
    # composite's inputs), and every listed file is classified above or by its
    # own artifact. No crate embeds or builds from a script or Git hook
    # (test_planner.py RepositoryEmbedTests keeps it that way), so an
    # unlisted script stays an input of whatever artifact lists it, never an
    # unknown input of the cw, desktop or workspace binary.
    unrelated_roots = {
        "apps",
        "deployments",
        "docs",
        "images",
        "packages",
        "proto",
        "libs",
        "scripts",
        ".githooks",
        ".github",
    }
    for path in paths:
        if path in exact_head_policy_paths:
            continue
        # A Rust test module only test builds compile (rust_test_only_sources).
        if path in test_only_paths:
            continue
        if any(
            fnmatch.fnmatchcase(path, pattern) for pattern in non_artifact_inputs
        ):
            continue
        if path in analyzed or path in known_root_inputs or path.endswith("/Cargo.lock"):
            continue
        matching_closure = [directory for directory in closure_dirs if path_under(path, directory)]
        if matching_closure:
            relative = path[len(matching_closure[0]) :].lstrip("/")
            if relative.startswith(("tests/", "test/", "benches/", "examples/")) or relative in {
                "README",
                "README.md",
                "LICENSE",
                "LICENSE.md",
            }:
                continue
            return path
        # Broad image inputs (notably crates/**) own a different artifact.
        # They cannot prove that an unknown file in this Rust closure is not
        # consumed by include_bytes!, a build script, or another source input.
        if any(
            fnmatch.fnmatchcase(path, pattern)
            for pattern in known_non_rust_artifact_inputs
        ):
            continue
        if any(path_under(path, directory) for directory in all_package_dirs):
            continue
        if any(directory and path_under(path, directory) for directory in known_artifact_directories):
            continue
        first = path.split("/", 1)[0]
        if first in unrelated_roots:
            continue
        return path
    return None


def policy_changed(
    paths: Iterable[str], non_artifact_inputs: Iterable[str]
) -> str | None:
    sensitive_prefixes = (
        "scripts/ci/plan/",
        "scripts/ci/select/",
        ".gitea/workflows/",
        "scripts/ci/receipts/",
        "scripts/ci/receipt/",
    )
    sensitive_files = {
        "scripts/ci/select/require-verification-results.sh",
        "scripts/ci/select/select-verification.sh",
        "scripts/ci/tests/test-emit-verification-matrices.sh",
        "scripts/ci/tests/test-require-verification-results.sh",
        "scripts/ci/tests/test-select-verification.sh",
        "scripts/ci/tests/test-shellcheck-policy-domain.sh",
        "scripts/ci/tests/test-verify-tested-tree-receipt.sh",
        "scripts/ci/verify/run-product-verification.sh",
        "scripts/ci/receipts/verify-tested-tree-receipt.sh",
    }
    for path in paths:
        if any(
            fnmatch.fnmatchcase(path, pattern)
            for pattern in non_artifact_inputs
        ):
            continue
        if path in sensitive_files or path.startswith(sensitive_prefixes):
            return path
    return None


def policy_hash(policy_tree: Path, graph: dict[str, Any]) -> tuple[str, str]:
    graph_path = policy_tree / "scripts/ci/plan/artifact-graph.json"
    graph_digest = sha256_bytes(graph_path.read_bytes())
    records = []
    for relative in graph.get("policy_files", []):
        path = policy_tree / relative
        if not path.is_file() or path.is_symlink():
            raise PlannerError(f"trusted policy file is missing or not regular: {relative}")
        records.append({"path": relative, "sha256": sha256_bytes(path.read_bytes())})
    return sha256_bytes(canonical_json(records)), graph_digest


def make_pull_request_baseline(repository: Path, target_base: str, head: str) -> dict[str, Any]:
    merge_base = git(repository, "merge-base", target_base, head)
    valid = bool(HEX40_RE.fullmatch(merge_base))
    reasons = [] if valid else ["git merge-base did not return one commit"]
    return {
        "schema": BASELINE_SCHEMA,
        "mode": "pull_request_merge_base",
        "target_base_commit": target_base,
        "baseline_commit": merge_base,
        "head_commit": head,
        "head_tree": git(repository, "rev-parse", f"{head}^{{tree}}"),
        "provenance": {"provider": "git", "comparison": "target-base merge-base to exact head"},
        "validation": {"valid": valid, "reasons": reasons},
    }


def _bounded_candidate(
    path: Path, label: str = "published support"
) -> tuple[dict[str, Any] | None, str, list[str]]:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_BASELINE_CANDIDATE_BYTES + 1)
    except OSError:
        return None, "0" * 64, [f"{label} candidate is unavailable"]
    if len(raw) > MAX_BASELINE_CANDIDATE_BYTES:
        return None, "0" * 64, [f"{label} candidate exceeds the size limit"]
    digest = sha256_bytes(raw)

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    try:
        candidate = json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError):
        return None, digest, [f"{label} candidate is malformed"]
    if not isinstance(candidate, dict):
        return None, digest, [f"{label} candidate is not an object"]
    return candidate, digest, []


def _git_is_ancestor(
    repository: Path, ancestor: str, head: str, label: str = "published support"
) -> bool:
    completed = subprocess.run(
        ["git", "merge-base", "--is-ancestor", ancestor, head],
        cwd=repository,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if completed.returncode not in (0, 1):
        raise PlannerError(f"Git could not validate the {label} ancestor")
    return completed.returncode == 0


def make_published_support_baseline(
    repository: Path,
    target_base: str,
    head: str,
    candidate_path: Path,
) -> dict[str, Any]:
    candidate, candidate_digest, reasons = _bounded_candidate(candidate_path)
    provenance: dict[str, Any] = {
        "provider": "ghcr",
        "candidate_sha256": candidate_digest,
        "images": {},
    }
    baseline_commit = head
    revisions: dict[str, str] = {}
    commit_tags: set[str] = set()

    if target_base != head:
        reasons.append("published support planning target is not the exact canonical head")
    if candidate is not None:
        if candidate.get("schema") != SUPPORT_CANDIDATE_SCHEMA:
            reasons.append("published support candidate schema is unsupported")
        retrieval = candidate.get("retrieval")
        if not isinstance(retrieval, dict):
            reasons.append("published support candidate omits retrieval status")
        elif retrieval.get("valid") is not True or retrieval.get("reasons") != []:
            reasons.append("published support candidate retrieval did not succeed")

        images = candidate.get("images")
        if not isinstance(images, dict):
            reasons.append("published support candidate omits image metadata")
        else:
            for name, expected_repository in SUPPORT_REPOSITORIES.items():
                image = images.get(name)
                if not isinstance(image, dict):
                    reasons.append(f"published support candidate omits {name} metadata")
                    continue
                repository_value = image.get("repository")
                tag = image.get("tag")
                digest = image.get("digest")
                revision = image.get("revision")
                provenance["images"][name] = {
                    "repository": repository_value if isinstance(repository_value, str) else None,
                    "tag": tag if isinstance(tag, str) else None,
                    "digest": digest if isinstance(digest, str) else None,
                    "revision": revision if isinstance(revision, str) else None,
                }
                if repository_value != expected_repository:
                    reasons.append(f"published support {name} repository is invalid")
                # The push run reads the moving latest pair; a dispatch for an
                # earlier commit reads its newest ancestor's pair by commit tag.
                # That tag may be an alias (alias-support-pair.sh): an earlier
                # pair under a later commit's tag, checked against Git below.
                if tag != "latest" and tag != revision:
                    if isinstance(tag, str) and HEX40_RE.fullmatch(tag):
                        commit_tags.add(tag)
                    else:
                        reasons.append(f"published support {name} tag is neither latest nor a commit")
                if not isinstance(digest, str) or not SHA256_DIGEST_RE.fullmatch(digest):
                    reasons.append(f"published support {name} digest is invalid")
                if not isinstance(revision, str) or not HEX40_RE.fullmatch(revision):
                    reasons.append(f"published support {name} revision is invalid")
                else:
                    revisions[name] = revision

    if len(revisions) == 2:
        source = revisions["base"]
        if source != revisions["workspace"]:
            reasons.append("published support image revisions do not match")
        else:
            try:
                resolved_source = resolve_commit(repository, source)
            except PlannerError:
                reasons.append("published support source is absent from canonical Git history")
            else:
                if not _git_is_ancestor(repository, resolved_source, head):
                    reasons.append("published support source is not an ancestor of the exact head")
                else:
                    baseline_commit = resolved_source
                for tag in sorted(commit_tags):
                    try:
                        resolved_tag = resolve_commit(repository, tag)
                    except PlannerError:
                        reasons.append("published support alias tag is absent from canonical Git history")
                        continue
                    if not (_git_is_ancestor(repository, resolved_source, resolved_tag)
                            and _git_is_ancestor(repository, resolved_tag, head)):
                        reasons.append("published support alias tag is not between its revision and the exact head")

    normalized_reasons = sorted(set(reasons))
    return {
        "schema": BASELINE_SCHEMA,
        "mode": "published_support_pair",
        "target_base_commit": target_base,
        "baseline_commit": baseline_commit,
        "head_commit": head,
        "head_tree": git(repository, "rev-parse", f"{head}^{{tree}}"),
        "provenance": provenance,
        "validation": {"valid": not normalized_reasons, "reasons": normalized_reasons},
    }


def make_deployed_source_baseline(
    repository: Path,
    target_base: str,
    head: str,
    candidate_path: Path,
) -> dict[str, Any]:
    candidate, candidate_digest, reasons = _bounded_candidate(
        candidate_path, "deployed source"
    )
    provenance: dict[str, Any] = {
        "provider": "codewire/deploy release",
        "candidate_sha256": candidate_digest,
        "release": {},
        "source": {},
    }
    baseline_commit = head
    source_sha: str | None = None

    if target_base != head:
        reasons.append("deployed-source planning target is not the exact canonical head")
    if candidate is not None:
        if candidate.get("schema") != DEPLOYED_SOURCE_CANDIDATE_SCHEMA:
            reasons.append("deployed source candidate schema is unsupported")

        retrieval = candidate.get("retrieval")
        if not isinstance(retrieval, dict):
            reasons.append("deployed source candidate omits retrieval status")
        elif retrieval.get("valid") is not True or retrieval.get("reasons") != []:
            reasons.append("deployed source candidate retrieval did not succeed")

        target = candidate.get("target")
        if not isinstance(target, dict):
            reasons.append("deployed source candidate omits target binding")
        else:
            target_repository = target.get("repository")
            target_head = target.get("head_sha")
            if set(target) != {"repository", "head_sha"}:
                reasons.append("deployed source target binding is ambiguous")
            if target_repository != "codewire/codewire":
                reasons.append("deployed source target repository is invalid")
            if target_head != head:
                reasons.append("deployed source candidate is stale for the exact head")

        release = candidate.get("release")
        if not isinstance(release, dict):
            reasons.append("deployed source candidate omits release identity")
        else:
            provenance["release"] = {
                "repository": release.get("repository"),
                "path": release.get("path"),
                "ref": release.get("ref"),
            }
            if set(release) != {"repository", "path", "ref"}:
                reasons.append("deployed source release identity is ambiguous")
            if release.get("repository") != "codewire/deploy":
                reasons.append("deployed source release repository is invalid")
            if release.get("path") != "environments/dev/release.json":
                reasons.append("deployed source release path is invalid")
            if release.get("ref") != "main":
                reasons.append("deployed source release ref is invalid")

        source = candidate.get("source")
        if not isinstance(source, dict):
            reasons.append("deployed source candidate omits source identity")
        else:
            repository_value = source.get("repository")
            sha_value = source.get("sha")
            provenance["source"] = {
                "repository": repository_value if isinstance(repository_value, str) else None,
                "sha": sha_value if isinstance(sha_value, str) else None,
            }
            if set(source) != {"repository", "sha"}:
                reasons.append("deployed source identity is ambiguous")
            if repository_value != "codewire/codewire":
                reasons.append("deployed source repository is invalid")
            if not isinstance(sha_value, str) or not HEX40_RE.fullmatch(sha_value):
                reasons.append("deployed source SHA is invalid")
            elif sha_value == "0" * 40:
                reasons.append("deployed source SHA is invalid")
            else:
                source_sha = sha_value

    if source_sha is not None:
        try:
            resolved_source = resolve_commit(repository, source_sha)
        except PlannerError:
            reasons.append("deployed source is absent from canonical Git history")
        else:
            if not _git_is_ancestor(repository, resolved_source, head, "deployed source"):
                reasons.append("deployed source is not an ancestor of the exact head")
            else:
                baseline_commit = resolved_source

    normalized_reasons = sorted(set(reasons))
    return {
        "schema": BASELINE_SCHEMA,
        "mode": "deployed_source",
        "target_base_commit": target_base,
        "baseline_commit": baseline_commit,
        "head_commit": head,
        "head_tree": git(repository, "rev-parse", f"{head}^{{tree}}"),
        "provenance": provenance,
        "validation": {"valid": not normalized_reasons, "reasons": normalized_reasons},
    }


def unclassified_result(reason: str) -> dict[str, Any]:
    return {
        "state": "unclassified",
        "baseline_fingerprint": None,
        "head_fingerprint": None,
        "explanations": [reason],
    }


def plan(
    repository: Path,
    target_base_revision: str,
    head_revision: str,
    trusted_policy_revision: str | None = None,
    baseline_candidate: Path | None = None,
    deployed_source_candidate: Path | None = None,
) -> dict[str, Any]:
    repository = repository.resolve()
    target_base = resolve_commit(repository, target_base_revision)
    head = resolve_commit(repository, head_revision)
    trusted_policy = resolve_commit(repository, trusted_policy_revision or target_base_revision)
    if baseline_candidate is not None and deployed_source_candidate is not None:
        raise PlannerError("baseline candidate modes are mutually exclusive")
    if deployed_source_candidate is not None:
        baseline = make_deployed_source_baseline(
            repository,
            target_base,
            head,
            deployed_source_candidate,
        )
    elif baseline_candidate is None:
        baseline = make_pull_request_baseline(repository, target_base, head)
    else:
        baseline = make_published_support_baseline(
            repository,
            target_base,
            head,
            baseline_candidate,
        )
    degraded: list[str] = []
    artifacts: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="codewire-ci-plan-") as temporary:
        temp = Path(temporary)
        policy_tree = temp / "policy"
        baseline_tree = temp / "baseline"
        head_tree = temp / "head"
        try:
            export_policy_tree(repository, trusted_policy, policy_tree)
            graph_path = policy_tree / "scripts/ci/plan/artifact-graph.json"
            graph = json.loads(graph_path.read_text())
            if graph.get("schema") != "codewire.ci-artifact-graph/v1":
                raise PlannerError("trusted artifact graph has an unsupported schema")
            non_artifact_inputs = trusted_non_artifact_inputs(graph)
            policy_digest, graph_digest = policy_hash(policy_tree, graph)
            rust_toolchain = trusted_rust_toolchain(policy_tree)
        except (OSError, json.JSONDecodeError, PlannerError) as exc:
            raise PlannerError(f"trusted policy could not be loaded: {exc}") from exc

        baseline_validation = baseline.get("validation")
        if (
            not isinstance(baseline_validation, dict)
            or baseline_validation.get("valid") is not True
            or baseline_validation.get("reasons") != []
        ):
            baseline_reasons = (
                baseline_validation.get("reasons")
                if isinstance(baseline_validation, dict)
                and isinstance(baseline_validation.get("reasons"), list)
                else ["baseline validation result is malformed"]
            )
            reason = "baseline validation failed: " + "; ".join(
                value for value in baseline_reasons if isinstance(value, str)
            )
            degraded.append(reason)
            for name in graph["artifacts"]:
                artifacts[name] = unclassified_result(reason)
        else:
            paths = changed_paths(repository, baseline["baseline_commit"], head)
            observed_policy_change = policy_changed(paths, non_artifact_inputs)
            # A PR candidate, or a main push planned with the previous main's
            # policy, must never use its proposed policy to reduce its own
            # checks, so policy changes remain fail-closed there. Protected
            # support and Dev planning execute the exact canonical head policy
            # against a validated ancestor baseline; in that mode the reviewed
            # head policy is authoritative and artifact fingerprints determine
            # whether publication is actually required, whatever else the
            # range changed. A policy path is never a Rust input; one that an
            # artifact lists still changes that artifact's fingerprint.
            exact_head_policy = (
                baseline.get("mode")
                in {"published_support_pair", "deployed_source"}
                and trusted_policy == head
                and target_base == head
            )
            exact_head_policy_paths = (
                {
                    path
                    for path in paths
                    if policy_changed([path], non_artifact_inputs) is not None
                }
                if exact_head_policy
                else set()
            )
            changed_policy_path = (
                None if exact_head_policy else observed_policy_change
            )
            try:
                baseline_index = export_git_tree(
                    repository, baseline["baseline_commit"], baseline_tree, return_index=True
                )
                head_index = export_git_tree(
                    repository, head, head_tree, return_index=True
                )
                assert baseline_index is not None and head_index is not None
            except PlannerError as exc:
                degraded.append(str(exc))
                for name in graph["artifacts"]:
                    artifacts[name] = unclassified_result(str(exc))
            else:
                known_artifact_directories = {
                    posixpath.dirname(candidate.get("manifest", ""))
                    for candidate in graph["artifacts"].values()
                    if candidate.get("kind") in {"rust-package", "rust-cache"}
                }
                known_non_rust_artifact_inputs = {
                    pattern
                    for candidate in graph["artifacts"].values()
                    if candidate.get("kind") in {"file-set", "composite"}
                    for pattern in normalized_input_patterns(
                        candidate,
                        candidate.get("kind", "artifact"),
                    )
                }
                baseline_fingerprints: dict[str, ArtifactFingerprint | RustFingerprint] = {}
                head_fingerprints: dict[str, ArtifactFingerprint | RustFingerprint] = {}
                baseline_cargo_universes: dict[str, CargoUniverse] = {}
                head_cargo_universes: dict[str, CargoUniverse] = {}
                classifying: set[str] = set()

                def classify(name: str) -> dict[str, Any]:
                    if name in artifacts:
                        return artifacts[name]
                    spec = graph["artifacts"].get(name)
                    if not isinstance(spec, dict):
                        return unclassified_result(f"artifact definition is missing: {name}")
                    if changed_policy_path and spec.get("kind") != "rust-cache":
                        result = unclassified_result(
                            f"trusted policy surface changed: {changed_policy_path}"
                        )
                        artifacts[name] = result
                        return result
                    if spec.get("kind") == "unmigrated":
                        result = unclassified_result(
                            "artifact resolver has not migrated to the canonical graph"
                        )
                        artifacts[name] = result
                        return result
                    if name in classifying:
                        result = unclassified_result(f"artifact dependency cycle includes: {name}")
                        artifacts[name] = result
                        return result
                    classifying.add(name)
                    try:
                        before = artifact_fingerprint(
                            name,
                            baseline_tree,
                            graph,
                            rust_toolchain,
                            baseline_index,
                            baseline_fingerprints,
                            cargo_universes=baseline_cargo_universes,
                        )
                        after = artifact_fingerprint(
                            name,
                            head_tree,
                            graph,
                            rust_toolchain,
                            head_index,
                            head_fingerprints,
                            cargo_universes=head_cargo_universes,
                        )
                        cache_fingerprints = (
                            {
                                "baseline_cache_fingerprint": before.fingerprint,
                                "head_cache_fingerprint": after.fingerprint,
                            }
                            if spec.get("kind") == "rust-cache"
                            else {}
                        )
                        dependency_failure = None
                        if spec.get("kind") == "composite":
                            for dependency in composite_dependencies(spec):
                                dependency_result = classify(dependency)
                                if dependency_result["state"] == "unclassified":
                                    dependency_failure = (
                                        f"dependency {dependency} is unclassified: "
                                        f"{dependency_result['explanations'][0]}"
                                    )
                                    break
                        if changed_policy_path:
                            result = {
                                "state": "unclassified",
                                "baseline_fingerprint": before.fingerprint,
                                "head_fingerprint": after.fingerprint,
                                **cache_fingerprints,
                                "explanations": [
                                    f"trusted policy surface changed: {changed_policy_path}"
                                ],
                            }
                        elif dependency_failure:
                            result = {
                                "state": "unclassified",
                                "baseline_fingerprint": before.fingerprint,
                                "head_fingerprint": after.fingerprint,
                                **cache_fingerprints,
                                "explanations": [dependency_failure],
                            }
                        elif before.fingerprint != after.fingerprint:
                            result = {
                                "state": "affected",
                                "baseline_fingerprint": before.fingerprint,
                                "head_fingerprint": after.fingerprint,
                                **cache_fingerprints,
                                "explanations": component_changes(before.document, after.document),
                            }
                        elif (
                            spec.get("kind") == "rust-package"
                            and isinstance(before, RustFingerprint)
                            and isinstance(after, RustFingerprint)
                        ):
                            unknown = has_unknown_reachable_path(
                                paths,
                                before,
                                after,
                                known_artifact_directories,
                                known_non_rust_artifact_inputs,
                                non_artifact_inputs,
                                exact_head_policy_paths,
                                baseline_index.test_only_sources()
                                | head_index.test_only_sources(),
                            )
                            if unknown:
                                result = {
                                    "state": "unclassified",
                                    "baseline_fingerprint": before.fingerprint,
                                    "head_fingerprint": after.fingerprint,
                                    **cache_fingerprints,
                                    "explanations": [
                                        f"changed path has no trusted ownership rule: {unknown}"
                                    ],
                                }
                            else:
                                result = {
                                    "state": "unaffected",
                                    "baseline_fingerprint": before.fingerprint,
                                    "head_fingerprint": after.fingerprint,
                                    **cache_fingerprints,
                                    "explanations": [
                                        "artifact fingerprint and owned inputs are unchanged"
                                    ],
                                }
                        else:
                            result = {
                                "state": "unaffected",
                                "baseline_fingerprint": before.fingerprint,
                                "head_fingerprint": after.fingerprint,
                                **cache_fingerprints,
                                "explanations": [
                                    "artifact fingerprint and owned inputs are unchanged"
                                ],
                            }
                    except (OSError, UnicodeError, tomllib.TOMLDecodeError, PlannerError) as exc:
                        reason = f"{name} classification failed: {exc}"
                        degraded.append(reason)
                        result = unclassified_result(reason)
                    finally:
                        classifying.discard(name)
                    artifacts[name] = result
                    return result

                for name in graph["artifacts"]:
                    classify(name)

    return {
        "schema": PLAN_SCHEMA,
        "trusted_policy": {
            "commit": trusted_policy,
            "policy_sha256": policy_digest,
            "graph_sha256": graph_digest,
        },
        "baseline": baseline,
        "artifacts": artifacts,
        "degraded_reasons": sorted(set(degraded)),
    }


def cargo_oracle(repository: Path, plan_document: dict[str, Any]) -> None:
    graph = json.loads((repository / "scripts/ci/plan/artifact-graph.json").read_text())
    for artifact, spec in graph["artifacts"].items():
        if spec.get("kind") not in {"rust-package", "rust-cache"}:
            continue
        with tempfile.TemporaryDirectory(prefix="codewire-ci-oracle-") as temporary:
            cargo_env = isolated_cargo_environment(Path(temporary))
            universe = discover_cargo_universe(repository, spec["manifest"], cargo_env)
            closure = (
                cargo_local_closure(
                    repository, universe, spec["package"], spec["manifest"]
                )
                if spec.get("kind") == "rust-package"
                else cargo_cache_closure(repository, universe, spec)
            )
        local_names = {package["name"] for package in universe.packages.values()}
        argv = [
            "cargo",
            "tree",
            "--locked",
            "--offline",
            "--edges",
            (
                "normal,build,dev"
                if spec.get("kind") == "rust-cache"
                and "dev" in spec["dependency_kinds"]
                else "normal,build"
            ),
            "--prefix",
            "none",
            "--format",
            "{p}",
        ]
        if spec.get("kind") == "rust-package":
            argv.extend(["-p", spec["package"]])
        elif spec["packages"] != "workspace":
            for package in spec["packages"]:
                argv.extend(["-p", package])
        else:
            argv.append("--workspace")
        if spec["manifest"] != "Cargo.toml":
            argv.extend(["--manifest-path", spec["manifest"]])
        output = _run(argv, cwd=repository, env={**os.environ, "CARGO_NET_OFFLINE": "true"})
        oracle_names = {
            line.split(" ", 1)[0]
            for line in output.decode().splitlines()
            if line.split(" ", 1)[0] in local_names
        }
        planner_names = {package["name"] for package in closure}
        missing = oracle_names - planner_names
        if missing:
            raise PlannerError(f"{artifact} Cargo oracle found missing local packages: {sorted(missing)}")
        if spec.get("kind") == "rust-package" and spec["package"] not in planner_names:
            raise PlannerError(f"{artifact} planner closure omitted its root package")
        if plan_document["artifacts"][artifact]["state"] == "unclassified":
            explanations = plan_document["artifacts"][artifact]["explanations"]
            if any("classification failed" in explanation for explanation in explanations):
                raise PlannerError(f"{artifact} is unclassified because its current-tree Cargo resolution failed")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", default=".", help="Git repository to inspect")
    parser.add_argument("--target-base", required=True, help="trusted pull-request target base revision")
    parser.add_argument("--head", required=True, help="exact proposed head revision")
    parser.add_argument(
        "--trusted-policy",
        help="revision containing the executing policy (defaults to --target-base)",
    )
    parser.add_argument(
        "--baseline-candidate",
        help="untrusted published-support registry candidate to validate before planning",
    )
    parser.add_argument(
        "--deployed-source-candidate",
        help="untrusted deployed-source release candidate to validate before planning",
    )
    parser.add_argument("--output", help="write the canonical JSON plan to this path instead of stdout")
    parser.add_argument("--check-cargo-oracle", action="store_true", help="compare local closure with cargo tree")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        document = plan(
            Path(args.repository),
            args.target_base,
            args.head,
            trusted_policy_revision=args.trusted_policy,
            baseline_candidate=(
                Path(args.baseline_candidate) if args.baseline_candidate else None
            ),
            deployed_source_candidate=(
                Path(args.deployed_source_candidate)
                if args.deployed_source_candidate
                else None
            ),
        )
        if args.check_cargo_oracle:
            cargo_oracle(Path(args.repository).resolve(), document)
    except PlannerError as exc:
        print(f"planner: {exc}", file=sys.stderr)
        return 2
    output = json.dumps(document, sort_keys=True, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(output)
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
