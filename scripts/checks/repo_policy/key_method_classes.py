"""Every method a key can reach is classified for API keys.

The Connect auth layer refuses an API key any method that
`crates/codewire-server-core/src/connect/admission/method_classes.rs` does not list
(#5688; docs/dev/AUTH-POLICY.md, "API key permissions and expiry"). That
fails closed, but a new method left out would silently refuse every key, and a
stale row would hide a renamed one. This check fails when an `rpc` in the
packages product mounts serve (`codewire.v1`, `codewire.console.v1`,
`codewire.testing.v1`) is missing from the table, when the table names a
method that no longer exists, or when it names one twice.
"""

from __future__ import annotations

from .shared import *

TABLE = "crates/codewire-server-core/src/connect/admission/method_classes.rs"
PROTO_DIRECTORIES = (
    "proto/codewire/v1",
    "proto/codewire/console/v1",
    "proto/codewire/testing/v1",
)
LINE_COMMENT = re.compile(r"//[^\n]*")
BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
PACKAGE = re.compile(r"\bpackage\s+([\w.]+)\s*;")
SERVICE = re.compile(r"\bservice\s+(\w+)\s*\{")
RPC = re.compile(r"\brpc\s+(\w+)\s*\(")
ROW = re.compile(
    r'\(\s*"(/[^"]+)"\s*,\s*(EveryKey|NeverKey|Needs\(\s*P::\w+\s*\))\s*,?\s*\)'
)


def strip_comments(text: str) -> str:
    return LINE_COMMENT.sub("", BLOCK_COMMENT.sub("", text))


def service_body(text: str, open_brace: int) -> str:
    depth = 0
    for index in range(open_brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace + 1 : index]
    return text[open_brace + 1 :]


def proto_methods(text: str) -> list[str]:
    """Full `/{package}.{Service}/{Method}` paths one proto file declares."""
    text = strip_comments(text)
    package = PACKAGE.search(text)
    if not package:
        return []
    methods = []
    for service in SERVICE.finditer(text):
        body = service_body(text, service.end() - 1)
        methods.extend(
            f"/{package.group(1)}.{service.group(1)}/{rpc.group(1)}"
            for rpc in RPC.finditer(body)
        )
    return methods


def table_rows(text: str) -> list[str]:
    return [row.group(1) for row in ROW.finditer(strip_comments(text))]


def compare(declared: list[str], rows: list[str]) -> list[str]:
    failures = []
    counted = Counter(rows)
    for path in sorted(path for path, count in counted.items() if count > 1):
        failures.append(f"{TABLE} lists {path} {counted[path]} times")
    listed = set(rows)
    for path in sorted(set(declared) - listed):
        failures.append(
            f"{path} is not in {TABLE}; give it a permission, EveryKey or NeverKey"
        )
    for path in sorted(listed - set(declared)):
        failures.append(f"{TABLE} lists {path}, which no proto in scope declares")
    return failures


def self_test() -> list[str]:
    failures: list[str] = []

    def expect(condition: object, message: str) -> None:
        if not condition:
            failures.append(f"key method classes self-test: {message}")

    proto = """
syntax = "proto3";
package codewire.v1;
// service CommentedService { rpc Hidden(A) returns (B); }
service ThingService {
  // rpc InComment(A) returns (B);
  rpc ListThings(A) returns (B) {
    option idempotency_level = NO_SIDE_EFFECTS;
  }
  rpc DeleteThing(A) returns (B);
  rpc WatchThings(stream A) returns (stream B);
}
/* service Old { rpc Gone(A) returns (B); } */
service OtherService {
  rpc Do(A) returns (B);
}
message A {}
"""
    declared = proto_methods(proto)
    expect(
        declared
        == [
            "/codewire.v1.ThingService/ListThings",
            "/codewire.v1.ThingService/DeleteThing",
            "/codewire.v1.ThingService/WatchThings",
            "/codewire.v1.OtherService/Do",
        ],
        f"proto methods parsed wrong: {declared}",
    )
    table = """
const METHOD_CLASSES: &[(&str, MethodClass)] = &[
    ("/codewire.v1.ThingService/ListThings", EveryKey),
    // ("/codewire.v1.Commented/Out", EveryKey),
    ("/codewire.v1.ThingService/DeleteThing", Needs(P::DeleteThings)),
    (
        "/codewire.v1.ThingService/WatchThings",
        EveryKey,
    ),
    ("/codewire.v1.OtherService/Do", NeverKey),
];
"""
    rows = table_rows(table)
    expect(len(rows) == 4, f"table rows parsed wrong: {rows}")
    expect(not compare(declared, rows), "a complete table was refused")
    missing = compare(declared + ["/codewire.v1.ThingService/NewThing"], rows)
    expect(
        len(missing) == 1 and "NewThing is not in" in missing[0],
        f"a method missing from the table was admitted: {missing}",
    )
    stale = compare(declared, rows + ["/codewire.v1.ThingService/Renamed"])
    expect(
        len(stale) == 1 and "Renamed, which no proto" in stale[0],
        f"a stale row was admitted: {stale}",
    )
    twice = compare(declared, rows + ["/codewire.v1.OtherService/Do"])
    expect(
        len(twice) == 1 and "2 times" in twice[0],
        f"a duplicate row was admitted: {twice}",
    )
    return failures


def check_key_method_classes(args: argparse.Namespace) -> int:
    if args.self_test:
        if report("key method classes", self_test()):
            return 1
        print("key method classes: OK (self-test)")
        return 0
    declared: list[str] = []
    for directory in PROTO_DIRECTORIES:
        for path in sorted((ROOT / directory).glob("*.proto")):
            declared.extend(proto_methods(path.read_text(encoding="utf-8")))
    rows = table_rows(read_text(TABLE))
    if report("key method classes", compare(declared, rows)):
        return 1
    print(f"key method classes: OK ({len(declared)} methods)")
    return 0
