"""Forbid new unsafe HTML DOM sinks in shipped packages/codewire-design/*.js (#6990).

Prevents XSS regressions by rejecting innerHTML, outerHTML, insertAdjacentHTML,
and document.write in shipped frontend JavaScript while pinning the exact
pre-existing legacy budget so it can only shrink.
"""

from __future__ import annotations

import re
from pathlib import Path

from .shared import ROOT, argparse

DESIGN_DIR = Path("packages/codewire-design")
SINK_RE = re.compile(r"(?:\.(?:innerHTML|outerHTML)\s*=|\.(?:insertAdjacentHTML)\s*\(|\bdocument\.write\s*\()")
LINE_COMMENT_RE = re.compile(r"^\s*//")

# Exact count of pre-existing innerHTML assignments per shipped JS file.
# Never increase; shrink or delete entries as legacy sites are migrated to
# document.createElement + textContent.
LEGACY_SINK_COUNTS: dict[str, int] = {
    "environments.js": 1,
    "public.js": 2,
}


def scan_dir(design_dir: Path) -> list[str]:
    failures: list[str] = []
    if not design_dir.is_dir():
        return [f"design-dom-sinks: missing {DESIGN_DIR}"]
    found_counts: dict[str, list[tuple[int, str]]] = {}
    for js_file in sorted(design_dir.glob("*.js")):
        if js_file.name.endswith(".test.js"):
            continue
        hits: list[tuple[int, str]] = []
        for idx, line in enumerate(js_file.read_text(encoding="utf-8").splitlines(), start=1):
            if LINE_COMMENT_RE.match(line):
                continue
            if SINK_RE.search(line):
                hits.append((idx, line.strip()))
        if hits:
            found_counts[js_file.name] = hits

    for name, hits in sorted(found_counts.items()):
        allowed = LEGACY_SINK_COUNTS.get(name, 0)
        if len(hits) > allowed:
            locs = ", ".join(f"{name}:{ln}" for ln, _ in hits)
            failures.append(
                f"design-dom-sinks: {DESIGN_DIR / name} has {len(hits)} unsafe DOM sink(s) "
                f"(allowed legacy budget: {allowed}) at {locs}; use document.createElement and .textContent"
            )
    for name, allowed in sorted(LEGACY_SINK_COUNTS.items()):
        actual = len(found_counts.get(name, []))
        if actual < allowed:
            failures.append(
                f"design-dom-sinks: legacy sink budget for {name} is {allowed} but only {actual} remain; "
                "tighten LEGACY_SINK_COUNTS in scripts/checks/repo_policy/design_dom_sinks.py"
            )
    return failures


def self_test() -> list[str]:
    import tempfile

    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="design-dom-sinks-") as td:
        d = Path(td)
        (d / "environments.js").write_text("template.innerHTML = html.trim();\n", encoding="utf-8")
        (d / "public.js").write_text("t.innerHTML = TARGET;\nlog.innerHTML = out;\n", encoding="utf-8")
        (d / "durable-terminal.js").write_text("// zero innerHTML\nel.textContent = x;\n", encoding="utf-8")
        good = scan_dir(d)
        if good:
            failures.append(f"self-test: valid dir failed: {good}")

        # New innerHTML in durable-terminal.js must fail.
        (d / "durable-terminal.js").write_text("el.innerHTML = msg;\n", encoding="utf-8")
        bad = scan_dir(d)
        if not any("durable-terminal.js" in msg for msg in bad):
            failures.append(f"self-test: new innerHTML sink not caught: {bad}")

        # insertAdjacentHTML must fail.
        (d / "durable-terminal.js").write_text("el.insertAdjacentHTML('beforeend', x);\n", encoding="utf-8")
        bad2 = scan_dir(d)
        if not any("durable-terminal.js" in msg for msg in bad2):
            failures.append(f"self-test: insertAdjacentHTML not caught: {bad2}")
    return failures


def check_design_dom_sinks(args: argparse.Namespace) -> int:
    if args.self_test:
        failures = self_test()
        if failures:
            for item in failures:
                print(item)
            return 1
        print("design-dom-sinks: OK (self-test)")
        return 0
    failures = scan_dir(ROOT / DESIGN_DIR)
    if failures:
        for item in failures:
            print(item)
        return 1
    print("design-dom-sinks: OK")
    return 0
