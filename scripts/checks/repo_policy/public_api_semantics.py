"""Static parity check between proto/codewire/v1/*.proto and local-vmm public_api/semantics.rs (#6990).

Catches newly added, renamed, or removed protobuf fields on messages enumerated
in crates/codewire-local-vmm/src/supervisor/public_api/semantics.rs in <0.2 s
without compiling codewire-local-vmm.
"""

from __future__ import annotations

import re
from pathlib import Path

from .shared import ROOT, argparse

PROTO_DIR = Path("proto/codewire/v1")
SEMANTICS_RS = Path("crates/codewire-local-vmm/src/supervisor/public_api/semantics.rs")

LINE_COMMENT_RE = re.compile(r"//[^\n]*")
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
FIELD_CONST_RE = re.compile(r"const\s+([A-Z0-9_]+)\s*:\s*&\[FieldSemantics\]\s*=\s*&\[(.*?)\];", re.S)
FIELD_CALL_RE = re.compile(r'field\(\s*(\d+)\s*,\s*"([a-zA-Z0-9_]+)"\s*,')


def _strip_comments(text: str) -> str:
    text = BLOCK_COMMENT_RE.sub("", text)
    return LINE_COMMENT_RE.sub("", text)


def parse_proto_messages(proto_dir: Path) -> dict[str, set[tuple[int, str]]]:
    """Parse message definitions under proto/codewire/v1/*.proto -> {full_name: {(num, name)}}."""
    messages: dict[str, set[tuple[int, str]]] = {}

    def walk_block(text: str, prefix: str) -> None:
        i = 0
        n = len(text)
        while i < n:
            while i < n and text[i].isspace():
                i += 1
            if i >= n:
                break
            # Check for nested message / enum / oneof / service / extend
            m_msg = re.match(r"message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", text[i:])
            if m_msg:
                name = m_msg.group(1)
                full = f"{prefix}.{name}"
                body, end = _extract_braces(text, i + m_msg.end() - 1)
                messages.setdefault(full, set())
                walk_message_body(body, full)
                i = end
                continue
            m_skip = re.match(r"(?:enum|service|extend)\s+[A-Za-z0-9_.]+\s*\{", text[i:])
            if m_skip:
                _, end = _extract_braces(text, i + m_skip.end() - 1)
                i = end
                continue
            # Advance to next semicolon or newline
            semi = text.find(";", i)
            if semi == -1:
                break
            i = semi + 1

    def walk_message_body(body: str, full: str) -> None:
        i = 0
        n = len(body)
        while i < n:
            while i < n and body[i].isspace():
                i += 1
            if i >= n:
                break
            m_msg = re.match(r"message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", body[i:])
            if m_msg:
                sub_name = m_msg.group(1)
                sub_full = f"{full}.{sub_name}"
                sub_body, end = _extract_braces(body, i + m_msg.end() - 1)
                messages.setdefault(sub_full, set())
                walk_message_body(sub_body, sub_full)
                i = end
                continue
            m_enum = re.match(r"enum\s+[A-Za-z_][A-Za-z0-9_]*\s*\{", body[i:])
            if m_enum:
                _, end = _extract_braces(body, i + m_enum.end() - 1)
                i = end
                continue
            m_oneof = re.match(r"oneof\s+[A-Za-z_][A-Za-z0-9_]*\s*\{", body[i:])
            if m_oneof:
                oneof_body, end = _extract_braces(body, i + m_oneof.end() - 1)
                walk_message_body(oneof_body, full)
                i = end
                continue
            semi = body.find(";", i)
            if semi == -1:
                break
            stmt = body[i:semi].strip()
            i = semi + 1
            if not stmt or stmt.startswith(("reserved ", "option ", "extensions ")):
                continue
            # Strip trailing field options [...]
            stmt_no_opt = re.sub(r"\[.*\]\s*$", "", stmt, flags=re.S).strip()
            m_field = re.match(
                r"^(?:(?:optional|repeated|required)\s+)?"
                r"(?:map\s*<[^>]+>|[.A-Za-z_][.A-Za-z0-9_]*)\s+"
                r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)$",
                stmt_no_opt,
            )
            if m_field:
                messages[full].add((int(m_field.group(2)), m_field.group(1)))

    for proto_file in sorted(proto_dir.glob("*.proto")):
        raw = _strip_comments(proto_file.read_text(encoding="utf-8"))
        m_pkg = re.search(r"\bpackage\s+([A-Za-z0-9_.]+)\s*;", raw)
        pkg = m_pkg.group(1) if m_pkg else "codewire.v1"
        walk_block(raw, pkg)
    return messages


def _extract_braces(text: str, open_idx: int) -> tuple[str, int]:
    depth = 0
    i = open_idx
    while i < len(text):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i + 1
        i += 1
    return text[open_idx + 1 :], len(text)


def parse_semantics_rs(text: str) -> dict[str, set[tuple[int, str]]]:
    clean = _strip_comments(text)
    const_fields: dict[str, set[tuple[int, str]]] = {}
    for name, body in FIELD_CONST_RE.findall(clean):
        const_fields[name] = {(int(num), fname) for num, fname in FIELD_CALL_RE.findall(body)}

    marker = "PUBLIC_MESSAGE_SEMANTICS"
    idx = clean.find(marker)
    if idx == -1:
        return {}
    block = clean[idx:]
    end_idx = block.find("];")
    if end_idx != -1:
        block = block[:end_idx]

    out: dict[str, set[tuple[int, str]]] = {}
    i = 0
    while True:
        pos = block.find("MessageSemantics", i)
        if pos == -1:
            break
        brace = block.find("{", pos)
        if brace == -1:
            break
        entry, end = _extract_braces(block, brace)
        i = end
        m_name = re.search(r'full_name\s*:\s*"([^"]+)"', entry)
        if not m_name:
            continue
        full_name = m_name.group(1)
        m_const = re.search(r"fields\s*:\s*([A-Z0-9_]+)\s*,?", entry)
        if m_const and m_const.group(1) in const_fields:
            out[full_name] = set(const_fields[m_const.group(1)])
        else:
            out[full_name] = {(int(num), fname) for num, fname in FIELD_CALL_RE.findall(entry)}
    return out


def validate_tree(root: Path) -> list[str]:
    failures: list[str] = []
    proto_dir = root / PROTO_DIR
    sem_path = root / SEMANTICS_RS
    if not proto_dir.is_dir():
        return [f"public-api-semantics: missing {PROTO_DIR}"]
    if not sem_path.is_file():
        return [f"public-api-semantics: missing {SEMANTICS_RS}"]

    protos = parse_proto_messages(proto_dir)
    semantics = parse_semantics_rs(sem_path.read_text(encoding="utf-8"))
    if not semantics:
        return [f"public-api-semantics: no PUBLIC_MESSAGE_SEMANTICS parsed from {SEMANTICS_RS}"]

    for full_name, expected in sorted(semantics.items()):
        actual = protos.get(full_name)
        if actual is None:
            failures.append(f"public-api-semantics: {full_name} not found in {PROTO_DIR}")
            continue
        missing = sorted(actual - expected)
        extra = sorted(expected - actual)
        if missing:
            formatted = ", ".join(f"{num}:{name}" for num, name in missing)
            failures.append(
                f"public-api-semantics: {full_name} has proto fields missing from {SEMANTICS_RS}: {formatted}"
            )
        if extra:
            formatted = ", ".join(f"{num}:{name}" for num, name in extra)
            failures.append(
                f"public-api-semantics: {full_name} in {SEMANTICS_RS} names non-existent proto fields: {formatted}"
            )
    return failures


def self_test() -> list[str]:
    import tempfile

    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="public-api-semantics-") as td:
        root = Path(td)
        (root / PROTO_DIR).mkdir(parents=True)
        (root / SEMANTICS_RS).parent.mkdir(parents=True)
        (root / PROTO_DIR / "env.proto").write_text(
            'syntax = "proto3";\npackage codewire.v1;\n'
            "message Environment {\n"
            "  string id = 1;\n"
            "  map<string, string> labels = 2;\n"
            "  oneof mode { string local = 3; }\n"
            "}\n",
            encoding="utf-8",
        )
        (root / SEMANTICS_RS).write_text(
            'const ENV_FIELDS: &[FieldSemantics] = &[field(1, "id", LOCAL), field(2, "labels", LOCAL), field(3, "local", ZERO)];\n'
            'pub const PUBLIC_MESSAGE_SEMANTICS: &[MessageSemantics] = &[MessageSemantics { full_name: "codewire.v1.Environment", fields: ENV_FIELDS }];\n',
            encoding="utf-8",
        )
        ok = validate_tree(root)
        if ok:
            failures.append(f"self-test: valid tree failed: {ok}")

        # Add a new field to proto without updating semantics.rs.
        (root / PROTO_DIR / "env.proto").write_text(
            'syntax = "proto3";\npackage codewire.v1;\n'
            "message Environment {\n"
            "  string id = 1;\n"
            "  map<string, string> labels = 2;\n"
            "  oneof mode { string local = 3; }\n"
            "  string tailscale = 53;\n"
            "}\n",
            encoding="utf-8",
        )
        bad = validate_tree(root)
        if not any("53:tailscale" in msg for msg in bad):
            failures.append(f"self-test: missing proto field 53:tailscale not caught: {bad}")
    return failures


def check_public_api_semantics(args: argparse.Namespace) -> int:
    if args.self_test:
        failures = self_test()
        if failures:
            for item in failures:
                print(item)
            return 1
        print("public-api-semantics: OK (self-test)")
        return 0
    failures = validate_tree(ROOT)
    if failures:
        for item in failures:
            print(item)
        return 1
    print("public-api-semantics: OK")
    return 0
