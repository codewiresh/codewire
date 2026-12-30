#!/usr/bin/env python3
"""Static lint against unguarded wall-clock throughput/latency assertions in debug tests.

Scans crates/**/tests/**/*.rs and #[cfg(test)] sections of crates/**/*.rs for:
1. Wall-clock throughput/rate assertions (creates_per_sec, ops_per_sec,
   req_per_sec, requests_per_sec, tx_per_sec, bytes_per_sec, mb_per_sec,
   mib_per_sec, throughput_*, or assertions over values divided by
   elapsed.as_secs_f64()/as_secs_f32()).
2. Tight sub-100ms wall-clock latency assertions (.elapsed() < Duration::from_nanos,
   from_micros, or from_millis(<=100), or .elapsed().as_nanos()/as_micros() < ...)
   in non-paused tests.

Such assertions flake under CPU contention in unoptimized debug builds on
shared CI VMs. Gate performance floors behind #[cfg(not(debug_assertions))]
(or if !cfg!(debug_assertions)), use virtual time (start_paused = true), or
document a functional non-blocking check with `// ci-timing-allow: <reason>`.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]
CRATES_DIR = ROOT / "crates"

ASSERT_START_RE = re.compile(r"\bassert(?:_eq|_ne)?!\s*\(")
QUICK_CANDIDATE_RE = re.compile(r"\.elapsed\(\)|per_sec|throughput_")
RATE_IDENT_RE = re.compile(
    r"\b(?:creates_per_sec|ops_per_sec|req_per_sec|requests_per_sec|tx_per_sec|"
    r"bytes_per_sec|mb_per_sec|mib_per_sec|throughput_[A-Za-z0-9_]*)\b"
)
ELAPSED_DIV_ASSIGN_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=[^;]*?/\s*[A-Za-z0-9_.]*\.as_secs_f(?:32|64)\(\)"
)
TIGHT_SUB_MS_RE = re.compile(
    r"\.elapsed\(\)\s*<=?\s*(?:std::time::)?Duration::from_(?:nanos|micros)\s*\("
    r"|\.elapsed\(\)\s*\.\s*as_(?:nanos|micros)\s*\(\)\s*<=?"
)
TIGHT_MS_RE = re.compile(
    r"\.elapsed\(\)\s*<=?\s*(?:std::time::)?Duration::from_millis\s*\(\s*([0-9_]+)\s*\)"
)
ALLOW_COMMENT_RE = re.compile(r"//\s*ci-timing-allow:\s*\S")
CFG_NOT_DEBUG_RE = re.compile(r"#\[\s*cfg\s*\(\s*not\s*\(\s*debug_assertions\s*\)\s*\)\s*\]")
IF_NOT_DEBUG_RE = re.compile(r"\bif\s+!\s*cfg!\s*\(\s*debug_assertions\s*\)")
START_PAUSED_RE = re.compile(r"start_paused\s*=\s*true|tokio::time::pause\s*\(")

# Tight baseline of pre-existing assertions that predate this lint.
# Do not add new entries here; gate new performance floors with
# #[cfg(not(debug_assertions))] or annotate functional checks with
# `// ci-timing-allow: <reason>`.
BASELINE_ALLOWLIST = {
    # TODO(#9128): remove once #9128 gates creates_per_sec behind #[cfg(not(debug_assertions))].
    "crates/codewire-metal-worker/tests/lifecycle_and_throughput.rs": 1,
    # Pre-existing streaming loopback throughput test; do not add more.
    "crates/codewire-daemon-bridge/src/file/tests/download.rs": 1,
    # Pre-existing functional non-blocking/immediate-wake checks (<50-100ms).
    "crates/codewire-cli/src/hosted_egress.rs": 1,
    "crates/codewire-orchestration/src/api/environments/suspend.rs": 1,
    "crates/codewire-tailnet/src/direct_udp/tests/derp_first.rs": 1,
}


def _strip_comments_and_strings_for_braces(line):
    out = []
    i = 0
    n = len(line)
    in_str = False
    while i < n:
        ch = line[i]
        if not in_str and ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            in_str = not in_str
            i += 1
            continue
        if not in_str:
            out.append(ch)
        i += 1
    return "".join(out)


def _collect_statement(lines, start_idx):
    """Collect a full assert!(...) macro invocation starting at start_idx."""
    buf = []
    depth = 0
    started = False
    for idx in range(start_idx, min(len(lines), start_idx + 15)):
        raw = lines[idx]
        buf.append(raw)
        code = _strip_comments_and_strings_for_braces(raw)
        for ch in code:
            if ch == "(":
                depth += 1
                started = True
            elif ch == ")":
                depth -= 1
                if started and depth <= 0:
                    return "\n".join(buf), idx
    return "\n".join(buf), min(len(lines) - 1, start_idx + 14)


def scan_rust_source(rel_path, text):
    """Return list of (line_no, reason) for unguarded debug timing assertions."""
    if not QUICK_CANDIDATE_RE.search(text):
        return []
    violations = []
    is_test_file = "/tests/" in f"/{rel_path}" or rel_path.endswith("_test.rs")
    lines = text.splitlines()

    brace_depth = 0
    cfg_test_depth = None
    not_debug_depths = []
    pending_not_debug_stmt = False
    paused_depths = []
    pending_paused_fn = False
    computed_rate_vars = set()

    for idx, line in enumerate(lines):
        stripped = line.strip()
        line_no = idx + 1

        if "#[cfg(test)]" in stripped:
            cfg_test_depth = brace_depth

        if CFG_NOT_DEBUG_RE.search(stripped):
            pending_not_debug_stmt = True
        if IF_NOT_DEBUG_RE.search(stripped):
            not_debug_depths.append(brace_depth)
        if START_PAUSED_RE.search(stripped):
            if "tokio::time::pause" in stripped:
                paused_depths.append(max(0, brace_depth - 1))
            else:
                pending_paused_fn = True

        in_test_ctx = is_test_file or (cfg_test_depth is not None)
        is_guarded = bool(not_debug_depths) or pending_not_debug_stmt
        is_paused = bool(paused_depths)

        if in_test_ctx:
            for m in ELAPSED_DIV_ASSIGN_RE.finditer(line):
                computed_rate_vars.add(m.group(1))

            if ASSERT_START_RE.search(line) and not stripped.startswith("//"):
                stmt, end_idx = _collect_statement(lines, idx)
                prev_line = lines[idx - 1] if idx > 0 else ""
                has_allow = bool(
                    ALLOW_COMMENT_RE.search(prev_line) or ALLOW_COMMENT_RE.search(stmt)
                )
                if not is_guarded and not has_allow:
                    rate_hit = RATE_IDENT_RE.search(stmt)
                    if not rate_hit and computed_rate_vars:
                        for var in computed_rate_vars:
                            if re.search(rf"\b{re.escape(var)}\b", stmt):
                                rate_hit = var
                                break
                    if rate_hit:
                        label = rate_hit.group(0) if hasattr(rate_hit, "group") else rate_hit
                        violations.append(
                            (
                                line_no,
                                f"unguarded debug throughput/rate assertion referencing '{label}' "
                                "(gate with #[cfg(not(debug_assertions))] or // ci-timing-allow: <reason>)",
                            )
                        )
                    elif not is_paused:
                        if TIGHT_SUB_MS_RE.search(stmt):
                            violations.append(
                                (
                                    line_no,
                                    "unguarded sub-millisecond wall-clock latency assertion in debug test "
                                    "(gate with #[cfg(not(debug_assertions))], use start_paused = true, "
                                    "or add // ci-timing-allow: <reason>)",
                                )
                            )
                        else:
                            ms_match = TIGHT_MS_RE.search(stmt)
                            if ms_match and int(ms_match.group(1).replace("_", "")) <= 100:
                                violations.append(
                                    (
                                        line_no,
                                        f"unguarded tight wall-clock latency assertion (<={ms_match.group(1)}ms) "
                                        "in debug test (gate with #[cfg(not(debug_assertions))], use "
                                        "start_paused = true, or add // ci-timing-allow: <reason>)",
                                    )
                                )

        code = _strip_comments_and_strings_for_braces(line)
        opens = code.count("{")
        closes = code.count("}")
        if opens > 0:
            if pending_not_debug_stmt:
                not_debug_depths.append(brace_depth)
                pending_not_debug_stmt = False
            if pending_paused_fn:
                paused_depths.append(brace_depth)
                pending_paused_fn = False
        elif pending_not_debug_stmt and ";" in code and not CFG_NOT_DEBUG_RE.search(stripped):
            pending_not_debug_stmt = False

        brace_depth += opens - closes
        if cfg_test_depth is not None and brace_depth <= cfg_test_depth and closes > 0:
            cfg_test_depth = None
        not_debug_depths = [d for d in not_debug_depths if brace_depth > d]
        paused_depths = [d for d in paused_depths if brace_depth > d]

    return violations


def scan_repository(crates_dir=CRATES_DIR, baseline=None):
    allowed = BASELINE_ALLOWLIST if baseline is None else baseline
    errors = []
    for path in sorted(crates_dir.rglob("*.rs")):
        rel = str(path.relative_to(crates_dir.parent))
        violations = scan_rust_source(rel, path.read_text(errors="replace"))
        limit = allowed.get(rel, 0)
        if len(violations) > limit:
            for line_no, reason in violations:
                errors.append(f"{rel}:{line_no}: {reason}")
    return errors


class NoDebugTimingAssertionsTests(unittest.TestCase):
    def test_repository_has_no_new_unguarded_debug_timing_assertions(self):
        errors = scan_repository()
        self.assertEqual(errors, [], "\n".join(errors))

    def test_rejects_unguarded_creates_per_sec_assertion(self):
        src = """
#[tokio::test]
async fn bench_creates() {
    let start = Instant::now();
    let creates_per_sec = 1000.0 / start.elapsed().as_secs_f64();
    assert!(creates_per_sec > 100.0);
}
"""
        violations = scan_rust_source("crates/example/tests/bench.rs", src)
        self.assertEqual(len(violations), 1, violations)
        self.assertIn("creates_per_sec", violations[0][1])

    def test_allows_cfg_not_debug_assertions_block(self):
        src = """
#[tokio::test]
async fn bench_creates() {
    let start = Instant::now();
    let creates_per_sec = 1000.0 / start.elapsed().as_secs_f64();
    #[cfg(not(debug_assertions))]
    {
        assert!(creates_per_sec > 500.0);
    }
}
"""
        self.assertEqual(scan_rust_source("crates/example/tests/bench.rs", src), [])

    def test_allows_cfg_not_debug_assertions_on_single_assert(self):
        src = """
#[test]
fn bench_ops() {
    let ops_per_sec = 100.0;
    #[cfg(not(debug_assertions))]
    assert!(ops_per_sec > 50.0);
}
"""
        self.assertEqual(scan_rust_source("crates/example/tests/bench.rs", src), [])

    def test_allows_explicit_ci_timing_allow_comment(self):
        src = """
#[test]
fn non_blocking_return() {
    let start = Instant::now();
    // ci-timing-allow: verifies synchronous return without sleeping
    assert!(start.elapsed() < Duration::from_millis(50));
}
"""
        self.assertEqual(scan_rust_source("crates/example/tests/non_blocking.rs", src), [])

    def test_rejects_unguarded_tight_latency_assertion_in_cfg_test(self):
        src = """
#[cfg(test)]
mod tests {
    #[test]
    fn fast_path() {
        let start = std::time::Instant::now();
        assert!(start.elapsed() < Duration::from_millis(25));
    }
}
"""
        violations = scan_rust_source("crates/example/src/lib.rs", src)
        self.assertEqual(len(violations), 1, violations)

    def test_allows_tokio_start_paused_virtual_clock(self):
        src = """
#[cfg(test)]
mod tests {
    #[tokio::test(start_paused = true)]
    async fn timeout_contract() {
        let start = tokio::time::Instant::now();
        assert!(start.elapsed() < Duration::from_millis(10));
    }
}
"""
        self.assertEqual(scan_rust_source("crates/example/src/lib.rs", src), [])

    def test_allows_protocol_timeout_over_100ms(self):
        src = """
#[test]
fn rpc_timeout_triggers() {
    let started = std::time::Instant::now();
    assert!(started.elapsed() < Duration::from_secs(5));
}
"""
        self.assertEqual(scan_rust_source("crates/example/tests/rpc.rs", src), [])


if __name__ == "__main__":
    unittest.main()
