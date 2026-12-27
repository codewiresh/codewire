#!/usr/bin/env python3
"""Slice a cargo-nextest .tar.zst archive into package-scoped slim archives.

Reuses the exact binaries already compiled in archive.tar.zst with unified
workspace features — zero cargo/rustc invocations, single decompress pass.

Usage:
    slice-nextest-archive.py [--zstd-level N] [--input-sha256-out FILE] INPUT.tar.zst OUTPUT.tar.zst=SPEC [...]

Where SPEC is either:
    pkg1,pkg2,...    keep only binaries belonging to those package names
    @shard:I/N       keep deterministic shard I of N (1 <= I <= N) of all binaries
    @none            keep metadata only (no test or non-test binaries)
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

BINARIES_META = "target/nextest/binaries-metadata.json"
CARGO_META = "target/nextest/cargo-metadata.json"
CHUNK_BYTES = 1024 * 1024
DEFAULT_ZSTD_LEVEL = 1
MAX_ZSTD_THREADS_PER_WRITER = 4


def die(msg: str) -> None:
    print(f"slice-nextest-archive: {msg}", file=sys.stderr)
    sys.exit(2)


def normalize_member_name(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def to_archive_path(raw_path: str, target_dir: str) -> str:
    prefix = target_dir.rstrip("/") + "/"
    if raw_path.startswith(prefix):
        return "target/" + raw_path[len(prefix) :]
    return "target/" + raw_path.lstrip("/")


def parse_specs(args: list[str]) -> list[tuple[Path, tuple[str, object]]]:
    specs: list[tuple[Path, tuple[str, object]]] = []
    for raw in args:
        if "=" not in raw:
            die(f"invalid slice spec (expected OUTPUT=SPEC): {raw}")
        out_str, spec_str = raw.split("=", 1)
        if not out_str or not spec_str:
            die(f"empty output or spec in slice spec: {raw}")
        if spec_str == "@none":
            specs.append((Path(out_str), ("none", None)))
        elif spec_str.startswith("@shard:"):
            parts = spec_str[len("@shard:") :].split("/")
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                die(f"invalid shard spec (expected @shard:I/N): {raw}")
            idx, total = int(parts[0]), int(parts[1])
            if total < 2 or idx < 1 or idx > total:
                die(f"shard index out of range in {raw}")
            specs.append((Path(out_str), ("shard", (idx, total))))
        else:
            pkgs = {p.strip() for p in spec_str.split(",") if p.strip()}
            if not pkgs:
                die(f"empty package list in slice spec: {raw}")
            specs.append((Path(out_str), ("pkgs", pkgs)))
    return specs


def build_slice_plan(
    binaries_meta: dict,
    cargo_meta: dict,
    spec: tuple[str, object],
) -> tuple[bytes, set[str], int, int]:
    pkg_id_to_name = {
        pkg["id"]: pkg["name"]
        for pkg in cargo_meta.get("packages", [])
        if "id" in pkg and "name" in pkg
    }

    rust_build_meta = binaries_meta.get("rust-build-meta") or {}
    target_dir = rust_build_meta.get("target-directory")
    if not isinstance(target_dir, str) or not target_dir:
        die("binaries-metadata.json missing rust-build-meta.target-directory")

    all_binaries = binaries_meta.get("rust-binaries")
    if not isinstance(all_binaries, dict):
        die("binaries-metadata.json missing rust-binaries")

    kind, value = spec
    if kind == "none":
        kept_binaries = {}
        non_test_pkg_ids: set[str] = set()
    elif kind == "pkgs":
        keep_pkgs = value
        assert isinstance(keep_pkgs, set)
        keep_pkg_ids = {
            pid for pid, name in pkg_id_to_name.items() if name in keep_pkgs
        }
        kept_binaries = {
            bid: entry
            for bid, entry in all_binaries.items()
            if entry.get("package-id") in keep_pkg_ids
        }
        if not kept_binaries:
            die(f"no test binaries matched packages: {sorted(keep_pkgs)}")
        non_test_pkg_ids = keep_pkg_ids
    else:
        idx, total = value  # type: ignore[misc]
        # Group lib test binaries together first so round-robin sharding spreads
        # the large unit-test suites evenly across shards rather than clumping
        # multiple heavy crates into the same shard.
        def _shard_sort_key(item: tuple[str, dict]) -> tuple[int, str, str]:
            bid, entry = item
            entry_kind = entry.get("kind", "")
            rank = 0 if entry_kind == "lib" else (1 if entry_kind == "bin" else 2)
            return (rank, str(entry.get("package-id", "")), bid)

        ordered = sorted(all_binaries.items(), key=_shard_sort_key)
        kept_binaries = {
            bid: entry
            for pos, (bid, entry) in enumerate(ordered)
            if (pos % total) == (idx - 1)
        }
        non_test_pkg_ids = {
            str(entry.get("package-id"))
            for entry in kept_binaries.values()
            if entry.get("package-id") is not None
        }

    all_non_test = rust_build_meta.get("non-test-binaries") or {}
    kept_non_test = {
        pid: entries
        for pid, entries in all_non_test.items()
        if pid in non_test_pkg_ids
    }

    kept_paths: set[str] = set()
    for entry in kept_binaries.values():
        bpath = entry.get("binary-path")
        if isinstance(bpath, str):
            kept_paths.add(to_archive_path(bpath, target_dir))
    for entries in kept_non_test.values():
        for item in entries:
            ipath = item.get("path")
            if isinstance(ipath, str):
                kept_paths.add(to_archive_path(ipath, target_dir))

    dropped_paths: set[str] = set()
    for entry in all_binaries.values():
        bpath = entry.get("binary-path")
        if isinstance(bpath, str):
            ap = to_archive_path(bpath, target_dir)
            if ap not in kept_paths:
                dropped_paths.add(ap)
    for entries in all_non_test.values():
        for item in entries:
            ipath = item.get("path")
            if isinstance(ipath, str):
                ap = to_archive_path(ipath, target_dir)
                if ap not in kept_paths:
                    dropped_paths.add(ap)

    filtered_meta = dict(binaries_meta)
    filtered_build_meta = dict(rust_build_meta)
    filtered_build_meta["non-test-binaries"] = kept_non_test
    filtered_meta["rust-build-meta"] = filtered_build_meta
    filtered_meta["rust-binaries"] = kept_binaries
    encoded = json.dumps(filtered_meta, separators=(",", ":")).encode("utf-8")
    return encoded, dropped_paths, len(kept_binaries), len(all_binaries)


def resolve_zstd_threads(writer_count: int) -> int:
    """Size per-writer zstd threads from CODEWIRE_CI_CPU_SHARE, never -T0.

    Kata CI guests expose 61 host vCPUs to nproc, so zstd -T0 across 7 writers
    spawns 427 threads and thrashes the guest's CPU share (#7909).
    """
    raw = os.environ.get("CODEWIRE_CI_CPU_SHARE", "").strip()
    if raw.isdigit() and int(raw) > 0:
        budget = int(raw)
    else:
        budget = os.cpu_count() or 4
    return max(1, min(MAX_ZSTD_THREADS_PER_WRITER, budget // max(1, writer_count)))


def hash_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class SliceWriter:
    def __init__(
        self,
        out_path: Path,
        filtered_meta_bytes: bytes,
        dropped_paths: set[str],
        kept_count: int,
        total_count: int,
        zstd_threads: int,
        zstd_level: int,
    ) -> None:
        self.out_path = out_path
        self.tmp_path = out_path.with_name(out_path.name + ".tmp")
        self.filtered_meta_bytes = filtered_meta_bytes
        self.dropped_paths = dropped_paths
        self.kept_count = kept_count
        self.total_count = total_count
        self.proc = subprocess.Popen(
            [
                "zstd",
                f"-T{zstd_threads}",
                f"-{zstd_level}",
                "-q",
                "-f",
                "-o",
                str(self.tmp_path),
            ],
            stdin=subprocess.PIPE,
        )
        assert self.proc.stdin is not None
        self.stream = self.proc.stdin

    def _normalized_header(self, info: tarfile.TarInfo, size: int | None = None) -> tarfile.TarInfo:
        # Build a clean header without stale PAX/GNU-sparse metadata. Python's
        # tarfile.extractfile() streams the logical expanded bytes of any
        # regular (including GNUTYPE_SPARSE) member, so emitting a normal
        # REGTYPE GNU-format header matches cargo-nextest's tar crate and never
        # triggers "sparse entry type listed but not GNU header" (#7909).
        header = tarfile.TarInfo(info.name)
        header.mode = info.mode
        header.uid = info.uid
        header.gid = info.gid
        header.uname = info.uname
        header.gname = info.gname
        header.mtime = info.mtime
        header.linkname = info.linkname
        header.devmajor = info.devmajor
        header.devminor = info.devminor
        if info.isfile() or info.type == tarfile.GNUTYPE_SPARSE:
            header.type = tarfile.REGTYPE
            header.size = info.size if size is None else size
        else:
            header.type = info.type
            header.size = 0 if size is None else size
        return header

    def write_bytes_member(self, info: tarfile.TarInfo, data: bytes) -> None:
        header = self._normalized_header(info, size=len(data))
        header.type = tarfile.REGTYPE
        self.stream.write(header.tobuf(format=tarfile.GNU_FORMAT))
        self.stream.write(data)
        rem = len(data) % 512
        if rem:
            self.stream.write(b"\0" * (512 - rem))

    def write_header(self, info: tarfile.TarInfo) -> None:
        header = self._normalized_header(info)
        self.stream.write(header.tobuf(format=tarfile.GNU_FORMAT))

    def finish(self) -> None:
        self.stream.write(b"\0" * 1024)
        self.stream.close()
        rc = self.proc.wait()
        if rc != 0:
            self.tmp_path.unlink(missing_ok=True)
            die(f"zstd compression failed for {self.out_path} (exit {rc})")
        os.replace(self.tmp_path, self.out_path)
        size = self.out_path.stat().st_size
        print(
            f"slice-nextest-archive: {self.out_path.name} kept "
            f"{self.kept_count}/{self.total_count} binaries ({size} bytes)"
        )

    def abort(self) -> None:
        try:
            self.stream.close()
        except OSError:
            pass
        try:
            self.proc.kill()
            self.proc.wait()
        except OSError:
            pass
        self.tmp_path.unlink(missing_ok=True)


def slice_archive(
    input_path: Path,
    specs: list[tuple[Path, tuple[str, object]]],
    *,
    zstd_level: int = DEFAULT_ZSTD_LEVEL,
    input_sha256_out: Path | None = None,
) -> None:
    zstd_threads = resolve_zstd_threads(len(specs))
    hash_result: dict[str, object] = {}
    hash_thread: threading.Thread | None = None
    if input_sha256_out is not None:
        def _run_hash() -> None:
            try:
                hash_result["digest"] = hash_file_sha256(input_path)
            except BaseException as exc:  # noqa: BLE001
                hash_result["error"] = exc

        hash_thread = threading.Thread(target=_run_hash, daemon=True)
        hash_thread.start()

    dec = subprocess.Popen(
        ["zstd", "-d", "-q", "-c", str(input_path)],
        stdout=subprocess.PIPE,
    )
    assert dec.stdout is not None
    writers: list[SliceWriter] = []
    try:
        binaries_meta_raw: bytes | None = None
        binaries_meta_info: tarfile.TarInfo | None = None
        cargo_meta_raw: bytes | None = None
        buffered: list[tuple[tarfile.TarInfo, bytes | None]] = []

        with tarfile.open(fileobj=dec.stdout, mode="r|") as tar:
            for member in tar:
                norm = normalize_member_name(member.name)
                if not writers:
                    data: bytes | None = None
                    if member.isfile():
                        extracted = tar.extractfile(member)
                        data = extracted.read() if extracted is not None else b""
                    if norm == BINARIES_META:
                        binaries_meta_raw = data
                        binaries_meta_info = member
                    elif norm == CARGO_META:
                        cargo_meta_raw = data
                        buffered.append((member, data))
                    else:
                        buffered.append((member, data))

                    if binaries_meta_raw is not None and cargo_meta_raw is not None:
                        binaries_meta = json.loads(binaries_meta_raw.decode("utf-8"))
                        cargo_meta = json.loads(cargo_meta_raw.decode("utf-8"))
                        for out_path, spec in specs:
                            encoded, dropped, kept_n, total_n = build_slice_plan(
                                binaries_meta, cargo_meta, spec
                            )
                            writer = SliceWriter(
                                out_path,
                                encoded,
                                dropped,
                                kept_n,
                                total_n,
                                zstd_threads=zstd_threads,
                                zstd_level=zstd_level,
                            )
                            assert binaries_meta_info is not None
                            writer.write_bytes_member(binaries_meta_info, encoded)
                            for b_info, b_data in buffered:
                                b_norm = normalize_member_name(b_info.name)
                                if b_norm in writer.dropped_paths:
                                    continue
                                if b_info.isfile():
                                    writer.write_bytes_member(b_info, b_data or b"")
                                else:
                                    writer.write_header(b_info)
                            writers.append(writer)
                        buffered.clear()
                    continue

                active = [w for w in writers if norm not in w.dropped_paths]
                if not active:
                    continue
                if member.islnk() and any(
                    normalize_member_name(member.linkname) in w.dropped_paths
                    for w in active
                ):
                    die(f"hardlink {member.name} targets dropped file {member.linkname}")

                if member.isfile():
                    extracted = tar.extractfile(member)
                    for w in active:
                        w.write_header(member)
                    remaining = member.size
                    while remaining > 0:
                        assert extracted is not None
                        chunk = extracted.read(min(CHUNK_BYTES, remaining))
                        if not chunk:
                            die(f"unexpected EOF reading {member.name}")
                        for w in active:
                            w.stream.write(chunk)
                        remaining -= len(chunk)
                    rem = member.size % 512
                    if rem:
                        pad = b"\0" * (512 - rem)
                        for w in active:
                            w.stream.write(pad)
                else:
                    for w in active:
                        w.write_header(member)

        if not writers:
            die(f"archive {input_path} missing {BINARIES_META} or {CARGO_META}")

        dec_rc = dec.wait()
        if dec_rc != 0:
            die(f"zstd decompression failed for {input_path} (exit {dec_rc})")
        for w in writers:
            w.finish()
        if hash_thread is not None:
            hash_thread.join()
            if "error" in hash_result:
                raise hash_result["error"]  # type: ignore[misc]
            assert input_sha256_out is not None
            digest = hash_result["digest"]
            assert isinstance(digest, str)
            tmp_sha = input_sha256_out.with_name(input_sha256_out.name + ".tmp")
            tmp_sha.write_text(f"{digest}\n", encoding="utf-8")
            os.replace(tmp_sha, input_sha256_out)
    except BaseException:
        for w in writers:
            w.abort()
        try:
            dec.kill()
            dec.wait()
        except OSError:
            pass
        if hash_thread is not None:
            hash_thread.join(timeout=5)
        raise


def main(argv: list[str]) -> int:
    zstd_level = DEFAULT_ZSTD_LEVEL
    input_sha256_out: Path | None = None
    pos: list[str] = []
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--zstd-level":
            if i + 1 >= len(argv):
                die("--zstd-level requires an integer level (1..19)")
            raw_level = argv[i + 1]
            if not raw_level.isdigit() or not (1 <= int(raw_level) <= 19):
                die(f"invalid --zstd-level (expected 1..19): {raw_level}")
            zstd_level = int(raw_level)
            i += 2
        elif arg == "--input-sha256-out":
            if i + 1 >= len(argv) or not argv[i + 1]:
                die("--input-sha256-out requires a file path")
            input_sha256_out = Path(argv[i + 1])
            i += 2
        elif arg.startswith("-"):
            die(f"unknown option: {arg}")
        else:
            pos.append(arg)
            i += 1

    if len(pos) < 2:
        die(
            "usage: slice-nextest-archive.py [--zstd-level N] [--input-sha256-out FILE] "
            "INPUT.tar.zst OUTPUT=pkg1,pkg2 [...]"
        )
    input_path = Path(pos[0])
    if not input_path.is_file():
        die(f"input archive does not exist: {input_path}")
    specs = parse_specs(pos[1:])
    slice_archive(
        input_path,
        specs,
        zstd_level=zstd_level,
        input_sha256_out=input_sha256_out,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
