"""Static guards against split-Pod metal-worker regressions (#8109).

In split-Pod Metal V2, `cw-metal-worker` and `cw-metal-holder` run in separate
Pods with separate PID namespaces, and per-VM engine roots and UID slots are
shared host resources. Three concrete failure classes are mechanically refused:

1. Direct `/proc/<pid>` filesystem probes inside
   `crates/codewire-metal-worker/src/hosted_guest*.rs`: guest/VMM PIDs live in
   the holder's PID namespace, so worker-side `/proc` probes must go through
   holder RPC. Only `/proc/self` (or `/proc/self/...`) and `/proc/net/route`
   are permitted locally; allowlist comments (`// split-pod-proc-allow: ...`)
   cannot exempt any other `/proc` path.
2. `fs::create_dir_all` on the per-VM `engine_root` directory inside
   `prepare_engine_root_dir`: creating the shared parent directory may use
   `create_dir_all(parent)`, but the per-VM `engine_root` itself must use
   `create_dir` so an existing directory fails closed with `AlreadyExists`.
3. Synchronous `uid_pool.release(...)` in a `Drop` impl after spawning an
   un-awaited holder teardown task (`ProvisioningGuard::drop` invariant): the
   UID slot must either be moved into the async teardown task and released only
   after teardown awaits completion, or guarded so the synchronous release path
   cannot run when an async holder teardown was spawned.
"""

from __future__ import annotations

from .shared import *

METAL_WORKER_SRC = "crates/codewire-metal-worker/src/"
HOSTED_GUEST_PREFIX = f"{METAL_WORKER_SRC}hosted_guest"
MANAGER_PATH = f"{METAL_WORKER_SRC}manager.rs"
TEST_SUFFIX = "_tests.rs"

_RUST_TOKEN_RE = re.compile(
    r"""
    (?P<line_comment>//[^\n]*)
    |(?P<block_open>/\*)
    |(?P<raw_str>(?:b|c)?r(?P<hashes>\#*)"[\s\S]*?"(?P=hashes))
    |(?P<str>(?:b|c)?"(?:\\.|[^"\\])*")
    |(?P<char>b?'(?:\\.|[^'\\])')
    """,
    re.VERBOSE,
)
_BLOCK_COMMENT_RE = re.compile(r"/\*|\*/")
_CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")

_PREPARE_ENGINE_ROOT_FN_RE = re.compile(
    r"\bfn\s+prepare_engine_root_dir\s*\((?P<params>[^)]*)\)"
)
_PATH_PARAM_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:&(?:std::path::)?Path\b|(?:std::path::)?PathBuf\b|impl\s+AsRef<(?:std::path::)?Path>)"
)
_DROP_IMPL_RE = re.compile(
    r"\bimpl\b[^{;]*\bDrop\s+for\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_SPAWN_CALL_RE = re.compile(r"(?:\btokio::|\.)\s*spawn\s*\(")
_HOLDER_TEARDOWN_RE = re.compile(r"\bteardown_vm(?:_async)?\s*\(")
_UID_RELEASE_RE = re.compile(r"\buid_pool\s*\.\s*release\s*\(")
_UID_SLOT_TAKE_RE = re.compile(r"\bself\s*\.\s*uid_slot\s*\.\s*take\s*\(\s*\)")
_ASSIGN_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:true|false)\b")
_LET_IF_BIND_RE = re.compile(r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*if\b")
_IF_COND_RE = re.compile(r"\bif\b")


def _blank_preserving_newlines(segment: str) -> str:
    return re.sub(r"[^\n]", " ", segment)


def _strip_rust_source(text: str) -> tuple[str, list[tuple[int, int, str]]]:
    """Return (code_no_strings_or_comments, string_literals).

    `code_no_strings_or_comments` has exact 1:1 character offsets and newlines
    with `text`, with comments and string literal interiors replaced by spaces.
    `string_literals` is a list of (start_offset, end_offset, inner_text) for
    all non-comment string literals.
    """
    out: list[str] = []
    strings: list[tuple[int, int, str]] = []
    n = len(text)
    pos = 0
    block_depth = 0

    while pos < n:
        if block_depth > 0:
            m = _BLOCK_COMMENT_RE.search(text, pos)
            if m is None:
                out.append(_blank_preserving_newlines(text[pos:]))
                break
            out.append(_blank_preserving_newlines(text[pos : m.end()]))
            if m.group(0) == "/*":
                block_depth += 1
            else:
                block_depth -= 1
            pos = m.end()
            continue

        m = _RUST_TOKEN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        if m.start() > pos:
            out.append(text[pos : m.start()])

        kind = m.lastgroup
        token = m.group(0)
        if kind == "line_comment":
            out.append(" " * len(token))
        elif kind == "block_open":
            out.append("  ")
            block_depth = 1
        elif kind == "raw_str":
            hashes = m.group("hashes") or ""
            quote_idx = token.index('"')
            inner = token[quote_idx + 1 : len(token) - 1 - len(hashes)]
            strings.append((m.start(), m.end(), inner))
            out.append(_blank_preserving_newlines(token))
        elif kind == "str":
            quote_idx = token.index('"')
            inner = token[quote_idx + 1 : -1]
            strings.append((m.start(), m.end(), inner))
            out.append(_blank_preserving_newlines(token))
        elif kind == "char":
            out.append(_blank_preserving_newlines(token))
        pos = m.end()

    return "".join(out), strings


def _find_matching_delimiter(code: str, open_idx: int, open_ch: str, close_ch: str) -> int | None:
    depth = 0
    for idx in range(open_idx, len(code)):
        ch = code[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return None


def _cfg_test_spans(code: str) -> list[tuple[int, int]]:
    """Return (start, end) spans of #[cfg(test)] items in comment/string-stripped code."""
    spans: list[tuple[int, int]] = []
    for m in _CFG_TEST_RE.finditer(code):
        idx = m.end()
        n = len(code)
        # Skip whitespace and any stacked attributes #[...] before the item.
        while idx < n:
            while idx < n and code[idx].isspace():
                idx += 1
            if idx < n and code[idx] == "#":
                bracket = code.find("[", idx)
                if bracket == -1:
                    break
                close_b = _find_matching_delimiter(code, bracket, "[", "]")
                if close_b is None:
                    break
                idx = close_b + 1
                continue
            break
        # Find the first `{` or `;` starting/ending the cfg(test) item.
        brace = code.find("{", idx)
        semi = code.find(";", idx)
        if semi != -1 and (brace == -1 or semi < brace):
            spans.append((m.start(), semi + 1))
        elif brace != -1:
            end_brace = _find_matching_delimiter(code, brace, "{", "}")
            if end_brace is not None:
                spans.append((m.start(), end_brace + 1))
    return spans


def _in_any_span(offset: int, spans: list[tuple[int, int]]) -> bool:
    for start, end in spans:
        if start <= offset < end:
            return True
    return False


def _is_allowed_proc_path(inner: str) -> bool:
    if ".." in inner.split("/"):
        return False
    return (
        inner == "/proc/self"
        or inner.startswith("/proc/self/")
        or inner == "/proc/net/route"
    )


def check_hosted_guest_proc_probes(
    path: str,
    text: str,
    *,
    parsed: tuple[str, list[tuple[int, int, str]], list[tuple[int, int]]] | None = None,
) -> list[str]:
    """Rule 1: ban direct /proc/<pid> filesystem probes in hosted_guest*.rs."""
    if path.endswith(TEST_SUFFIX) or "/proc" not in text:
        return []
    if parsed is None:
        code, strings = _strip_rust_source(text)
        test_spans = _cfg_test_spans(code)
    else:
        code, strings, test_spans = parsed
    failures: list[str] = []
    for start, _end, inner in strings:
        if _in_any_span(start, test_spans):
            continue
        if inner != "/proc" and not inner.startswith("/proc/"):
            continue
        if _is_allowed_proc_path(inner):
            continue
        ln = line_number(text, start)
        failures.append(
            f"{path}:{ln}: direct procfs probe {inner!r} is forbidden in split-Pod "
            f"hosted_guest code; route PID/process inspection through cw-metal-holder "
            f"RPC (only /proc/self or /proc/net/route may be accessed locally)"
        )
    return failures


def check_prepare_engine_root_dir(
    path: str,
    text: str,
    *,
    parsed: tuple[str, list[tuple[int, int, str]], list[tuple[int, int]]] | None = None,
) -> tuple[list[str], bool]:
    """Rule 2: ban create_dir_all on per-VM engine_root in prepare_engine_root_dir.

    Returns (failures, found_fn).
    """
    if path.endswith(TEST_SUFFIX) or "prepare_engine_root_dir" not in text:
        return [], False
    if parsed is None:
        code, _strings = _strip_rust_source(text)
        test_spans = _cfg_test_spans(code)
    else:
        code, _strings, test_spans = parsed
    failures: list[str] = []
    found = False

    for m in _PREPARE_ENGINE_ROOT_FN_RE.finditer(code):
        if _in_any_span(m.start(), test_spans):
            continue
        found = True
        params = m.group("params")
        param_match = _PATH_PARAM_RE.search(params)
        root_param = param_match.group(1) if param_match else "engine_root"

        brace = code.find("{", m.end())
        if brace == -1:
            continue
        end_brace = _find_matching_delimiter(code, brace, "{", "}")
        if end_brace is None:
            continue
        body = code[brace : end_brace + 1]

        create_dir_all_re = re.compile(
            rf"\bcreate_dir_all\s*\(\s*&?\s*{re.escape(root_param)}\b"
        )
        for bad in create_dir_all_re.finditer(body):
            ln = line_number(text, brace + bad.start())
            failures.append(
                f"{path}:{ln}: prepare_engine_root_dir must not use create_dir_all({root_param}); "
                f"use create_dir({root_param}) so existing per-VM engine roots fail closed on AlreadyExists"
            )

        dir_builder_recursive_re = re.compile(
            rf"\bDirBuilder\b[^;]*\.recursive\s*\(\s*true\s*\)[^;]*\.create\s*\(\s*&?\s*{re.escape(root_param)}\b"
        )
        for bad in dir_builder_recursive_re.finditer(body):
            ln = line_number(text, brace + bad.start())
            failures.append(
                f"{path}:{ln}: prepare_engine_root_dir must not use recursive DirBuilder on {root_param}; "
                f"use create_dir({root_param}) so existing per-VM engine roots fail closed on AlreadyExists"
            )

        create_dir_re = re.compile(
            rf"\bcreate_dir\s*\(\s*&?\s*{re.escape(root_param)}\b"
        )
        if not create_dir_re.search(body):
            ln = line_number(text, m.start())
            failures.append(
                f"{path}:{ln}: prepare_engine_root_dir must create {root_param} via fail-closed "
                f"create_dir({root_param})"
            )

    return failures, found


def _enclosing_brace_spans(body: str, offset: int) -> list[tuple[int, int]]:
    """Return all (open_brace, close_brace) spans in `body` enclosing `offset`, innermost first."""
    stack: list[int] = []
    enclosing: list[tuple[int, int]] = []
    for idx, ch in enumerate(body):
        if ch == "{":
            stack.append(idx)
        elif ch == "}" and stack:
            open_idx = stack.pop()
            if open_idx < offset < idx:
                enclosing.append((open_idx, idx))
    enclosing.sort(key=lambda pair: pair[1] - pair[0])
    return enclosing


def _guard_idents_for_release(body: str, rel_offset: int) -> set[str]:
    """Collect identifiers referenced in `if ...` conditions enclosing `rel_offset`."""
    idents: set[str] = set()
    for open_idx, _close_idx in _enclosing_brace_spans(body, rel_offset):
        # Scan backwards from `{` to the nearest preceding `;`, `{`, or `}` to find `if <cond> {`.
        seg_start = open_idx - 1
        while seg_start >= 0 and body[seg_start] not in ";{}":
            seg_start -= 1
        header = body[seg_start + 1 : open_idx]
        if _IF_COND_RE.search(header):
            for ident in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", header):
                idents.add(ident)
    return idents


def _spawn_branch_flags(body: str, spawn_start: int, spawn_end: int) -> set[str]:
    """Collect bool flags assigned in the branch containing `spawn(...)` or bound by its enclosing `let x = if ...`."""
    flags: set[str] = set()
    enclosing = _enclosing_brace_spans(body, spawn_start)
    if enclosing:
        branch_open, branch_close = enclosing[0]
        # Assignments in the spawn branch outside the spawn closure itself.
        prefix = body[branch_open:spawn_start]
        suffix = body[spawn_end:branch_close]
        for segment in (prefix, suffix):
            for m in _ASSIGN_IDENT_RE.finditer(segment):
                flags.add(m.group(1))
    # Also check any enclosing `let <flag> = if ... { ... spawn(...); ... }` binding.
    for open_idx, _close_idx in enclosing:
        seg_start = open_idx - 1
        while seg_start >= 0 and body[seg_start] not in ";{}":
            seg_start -= 1
        header = body[seg_start + 1 : open_idx]
        for m in _LET_IF_BIND_RE.finditer(header):
            flags.add(m.group(1))
    return flags


def check_drop_sync_uid_release(
    path: str,
    text: str,
    *,
    parsed: tuple[str, list[tuple[int, int, str]], list[tuple[int, int]]] | None = None,
) -> tuple[list[str], bool]:
    """Rule 3: ban synchronous uid_pool.release(...) after spawning un-awaited holder teardown in Drop.

    Returns (failures, found_provisioning_guard_drop).
    """
    if path.endswith(TEST_SUFFIX) or "Drop" not in text:
        return [], False
    if "ProvisioningGuard" not in text and ("uid_pool" not in text or "teardown_vm" not in text):
        return [], False
    if parsed is None:
        code, _strings = _strip_rust_source(text)
        test_spans = _cfg_test_spans(code)
    else:
        code, _strings, test_spans = parsed
    failures: list[str] = []
    found_provisioning_guard = False

    for m in _DROP_IMPL_RE.finditer(code):
        if _in_any_span(m.start(), test_spans):
            continue
        type_name = m.group(1)
        if type_name == "ProvisioningGuard":
            found_provisioning_guard = True

        brace = code.find("{", m.end())
        if brace == -1:
            continue
        end_brace = _find_matching_delimiter(code, brace, "{", "}")
        if end_brace is None:
            continue
        body = code[brace : end_brace + 1]

        teardown_spawns: list[tuple[int, int]] = []
        for sm in _SPAWN_CALL_RE.finditer(body):
            open_paren = sm.end() - 1
            close_paren = _find_matching_delimiter(body, open_paren, "(", ")")
            if close_paren is None:
                continue
            spawn_body = body[open_paren : close_paren + 1]
            if not _HOLDER_TEARDOWN_RE.search(spawn_body):
                continue
            teardown_spawns.append((sm.start(), close_paren + 1))

            # If uid_pool.release(...) is inside the spawned task, it must come
            # AFTER an awaited holder teardown.
            rel_in_spawn = _UID_RELEASE_RE.search(spawn_body)
            if rel_in_spawn is not None:
                td_match = _HOLDER_TEARDOWN_RE.search(spawn_body)
                if td_match is None or rel_in_spawn.start() < td_match.end():
                    ln = line_number(text, brace + open_paren + rel_in_spawn.start())
                    failures.append(
                        f"{path}:{ln}: {type_name}::drop releases uid_pool before holder teardown "
                        f"completes inside spawned rollback task"
                    )
                elif ".await" not in spawn_body[td_match.end() : rel_in_spawn.start()]:
                    ln = line_number(text, brace + open_paren + rel_in_spawn.start())
                    failures.append(
                        f"{path}:{ln}: {type_name}::drop releases uid_pool without awaiting holder "
                        f"teardown inside spawned rollback task"
                    )

        if not teardown_spawns:
            continue

        for rm in _UID_RELEASE_RE.finditer(body):
            if _in_any_span(rm.start(), teardown_spawns):
                continue
            guard_idents = _guard_idents_for_release(body, rm.start())

            unsafe_spawn = False
            for sp_start, sp_end in teardown_spawns:
                enclosing = _enclosing_brace_spans(body, sp_start)
                branch_text = (
                    body[enclosing[0][0] : enclosing[0][1]] if enclosing else body[sp_start:sp_end]
                )
                # Safe mechanism 1: spawn branch takes self.uid_slot.take() so sync path sees None.
                if _UID_SLOT_TAKE_RE.search(branch_text):
                    continue
                # Safe mechanism 2: spawn branch sets/binds a flag checked in the sync release's `if`.
                flags = _spawn_branch_flags(body, sp_start, sp_end)
                if flags & guard_idents:
                    continue
                unsafe_spawn = True
                break

            if unsafe_spawn:
                ln = line_number(text, brace + rm.start())
                failures.append(
                    f"{path}:{ln}: {type_name}::drop calls uid_pool.release(...) synchronously "
                    f"after spawning an un-awaited holder teardown; move self.uid_slot.take() "
                    f"into the async teardown task or quarantine when async teardown is spawned"
                )

    return failures, found_provisioning_guard


def self_test() -> list[str]:
    failures: list[str] = []

    def expect(condition: object, message: str) -> None:
        if not condition:
            failures.append(f"metal worker split-pod self-test: {message}")

    hg = "crates/codewire-metal-worker/src/hosted_guest.rs"
    # Rule 1: /proc probes
    expect(
        check_hosted_guest_proc_probes(hg, 'fn f(pid: u32) { let _ = format!("/proc/{pid}/status"); }'),
        "format!(/proc/{pid}/status) was admitted",
    )
    expect(
        check_hosted_guest_proc_probes(hg, 'fn f() { let _ = Path::new("/proc").join("123"); }'),
        'Path::new("/proc") was admitted',
    )
    expect(
        check_hosted_guest_proc_probes(
            hg,
            'fn f(pid: u32) {\n    // split-pod-proc-allow: trying to bypass\n    let _ = format!("/proc/{pid}/stat");\n}',
        ),
        "allowlist comment bypassed /proc/{pid} ban",
    )
    expect(
        not check_hosted_guest_proc_probes(hg, 'fn f() { let _ = fs::metadata("/proc/self/pagemap"); }'),
        "/proc/self/pagemap was refused",
    )
    expect(
        not check_hosted_guest_proc_probes(
            hg,
            'fn f() {\n    // split-pod-proc-allow: worker host default route\n    let _ = fs::read_to_string("/proc/net/route");\n}',
        ),
        "/proc/net/route was refused",
    )
    expect(
        not check_hosted_guest_proc_probes(hg, '// /proc/{pid}/environ in comment\nfn f() { let _ = "skips /proc check"; }'),
        "comment or prose string mentioning /proc was refused",
    )

    # Rule 2: prepare_engine_root_dir
    bad_prepare = """
    fn prepare_engine_root_dir(&self, engine_root: &Path, uid: u32, gid: u32) -> Result<(), WorkerError> {
        if let Some(parent) = engine_root.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(engine_root)?;
        Ok(())
    }
    """
    errs, found = check_prepare_engine_root_dir(hg, bad_prepare)
    expect(found and errs, "create_dir_all(engine_root) was admitted")

    good_prepare = """
    fn prepare_engine_root_dir(&self, engine_root: &Path, uid: u32, gid: u32) -> Result<(), WorkerError> {
        if let Some(parent) = engine_root.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir(engine_root)?;
        Ok(())
    }
    """
    errs, found = check_prepare_engine_root_dir(hg, good_prepare)
    expect(found and not errs, f"create_dir(engine_root) was refused: {errs}")

    # Rule 3: ProvisioningGuard::drop
    bad_drop = """
    impl<M: Borrow<MetalVmManager>> Drop for ProvisioningGuard<M> {
        fn drop(&mut self) {
            if let Some(vmm) = self.launched_vmm.take() {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        let _ = holder.teardown_vm_async(id, Some(0)).await;
                    });
                }
            }
            if let Some(uid_slot) = self.uid_slot.take() {
                if cgroup_destroyed {
                    manager.uid_pool.release(uid_slot);
                }
            }
        }
    }
    """
    errs, found = check_drop_sync_uid_release(MANAGER_PATH, bad_drop)
    expect(found and errs, "sync uid_pool.release after spawned holder teardown was admitted")

    good_drop_moved = """
    impl<M: Borrow<MetalVmManager>> Drop for ProvisioningGuard<M> {
        fn drop(&mut self) {
            if let Some(vmm) = self.launched_vmm.take() {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let uid_slot = self.uid_slot.take();
                    rt.spawn(async move {
                        let _ = holder.teardown_vm_async(id, Some(0)).await;
                        if let Some(slot) = uid_slot {
                            uid_pool.release(slot);
                        }
                    });
                }
            }
            if let Some(uid_slot) = self.uid_slot.take() {
                if cgroup_destroyed {
                    manager.uid_pool.release(uid_slot);
                }
            }
        }
    }
    """
    errs, found = check_drop_sync_uid_release(MANAGER_PATH, good_drop_moved)
    expect(found and not errs, f"uid_slot moved into async teardown was refused: {errs}")

    good_drop_flagged = """
    impl<M: Borrow<MetalVmManager>> Drop for ProvisioningGuard<M> {
        fn drop(&mut self) {
            let mut async_teardown_spawned = false;
            if let Some(vmm) = self.launched_vmm.take() {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    async_teardown_spawned = true;
                    rt.spawn(async move {
                        let _ = holder.teardown_vm_async(id, Some(0)).await;
                    });
                }
            }
            if let Some(uid_slot) = self.uid_slot.take() {
                if cgroup_destroyed && !async_teardown_spawned {
                    manager.uid_pool.release(uid_slot);
                } else {
                    manager.uid_pool.quarantine(uid_slot);
                }
            }
        }
    }
    """
    errs, found = check_drop_sync_uid_release(MANAGER_PATH, good_drop_flagged)
    expect(found and not errs, f"flag-guarded sync uid_pool.release was refused: {errs}")

    return failures


def check_metal_worker_split_pod(args: argparse.Namespace) -> int:
    if args.self_test:
        if report("metal worker split-pod", self_test()):
            return 1
        print("metal worker split-pod: OK (self-test)")
        return 0

    src_dir = ROOT / METAL_WORKER_SRC
    if not src_dir.is_dir():
        return report("metal worker split-pod", [f"{METAL_WORKER_SRC} directory not found"])

    rs_paths = sorted(
        str(p.relative_to(ROOT))
        for p in src_dir.rglob("*.rs")
        if p.is_file()
    )

    failures: list[str] = []
    found_prepare_engine_root_dir = False
    found_provisioning_guard_drop = False

    for path in rs_paths:
        if path.endswith(TEST_SUFFIX):
            continue
        text = read_text(path)
        is_hosted_guest = path.startswith(HOSTED_GUEST_PREFIX)
        needs_proc = is_hosted_guest and "/proc" in text
        needs_prepare = is_hosted_guest and "prepare_engine_root_dir" in text
        needs_drop = "Drop" in text and (
            "ProvisioningGuard" in text
            or ("uid_pool" in text and "teardown_vm" in text)
        )
        if not (needs_proc or needs_prepare or needs_drop):
            continue

        code, strings = _strip_rust_source(text)
        parsed = (code, strings, _cfg_test_spans(code))

        if needs_proc:
            failures.extend(check_hosted_guest_proc_probes(path, text, parsed=parsed))
        if needs_prepare:
            prep_errs, found_prep = check_prepare_engine_root_dir(path, text, parsed=parsed)
            failures.extend(prep_errs)
            found_prepare_engine_root_dir = found_prepare_engine_root_dir or found_prep
        if needs_drop:
            drop_errs, found_pg = check_drop_sync_uid_release(path, text, parsed=parsed)
            failures.extend(drop_errs)
            if path == MANAGER_PATH and found_pg:
                found_provisioning_guard_drop = True

    if not found_prepare_engine_root_dir:
        failures.append(
            f"{HOSTED_GUEST_PREFIX}*.rs no longer defines fn prepare_engine_root_dir; update this check"
        )
    if not found_provisioning_guard_drop:
        failures.append(
            f"{MANAGER_PATH} no longer defines Drop for ProvisioningGuard; update this check"
        )

    if report("metal worker split-pod", failures):
        return 1
    print(f"metal worker split-pod: OK ({len(rs_paths)} Rust source files)")
    return 0
