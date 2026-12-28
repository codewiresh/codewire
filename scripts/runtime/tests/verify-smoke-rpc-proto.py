#!/usr/bin/env python3
"""Verify Connect RPC JSON payloads in scripts/runtime/ against proto/ definitions.

Parses proto/codewire/**/*.proto (services, messages, nested types, camelCase
JSON field names, reserved field names, and enums), extracts every Connect RPC
JSON payload constructed by shell and Python scripts under scripts/runtime/,
and fails fast on:
  - unknown services or RPC methods
  - reserved fields (e.g. removed top-level CreateEnvironmentRequest fields)
  - unknown fields (including typos or wrong units like memoryMb vs memoryMib)
  - invalid enum literals (e.g. "standard" instead of "ISOLATION_TIER_STANDARD")
  - missing required nested messages (e.g. CreateEnvironmentRequest.projectSpec)
  - structural type mismatches (e.g. scalar where message/array is expected)

Can also validate concrete JSON payloads captured from hermetic test runs via
--validate-jsonl <path>.
"""

from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
import shlex
import sys
from dataclasses import dataclass, field
from typing import Any

SCALAR_TYPES = frozenset(
    {
        "double",
        "float",
        "int32",
        "int64",
        "uint32",
        "uint64",
        "sint32",
        "sint64",
        "fixed32",
        "fixed64",
        "sfixed32",
        "sfixed64",
        "bool",
        "string",
        "bytes",
    }
)

INT_TYPES = frozenset(
    {
        "int32",
        "int64",
        "uint32",
        "uint64",
        "sint32",
        "sint64",
        "fixed32",
        "fixed64",
        "sfixed32",
        "sfixed64",
    }
)

FLOAT_TYPES = frozenset({"double", "float"})

WELL_KNOWN_TYPES = frozenset(
    {
        "google.protobuf.Duration",
        "google.protobuf.Timestamp",
        "google.protobuf.Struct",
        "google.protobuf.Value",
        "google.protobuf.ListValue",
        "google.protobuf.FieldMask",
        "google.protobuf.Empty",
        "google.protobuf.Any",
        "google.protobuf.StringValue",
        "google.protobuf.Int32Value",
        "google.protobuf.Int64Value",
        "google.protobuf.UInt32Value",
        "google.protobuf.UInt64Value",
        "google.protobuf.BoolValue",
    }
)

RPC_METHOD_RE = re.compile(
    r"/?(codewire\.[a-z0-9_.]+\.[A-Za-z0-9_]+Service)/([A-Za-z0-9_]+)"
)
RPC_TWO_ARG_RE = re.compile(
    r"\b(codewire\.[a-z0-9_.]+\.[A-Za-z0-9_]+Service)\s+([A-Z][A-Za-z0-9_]+)\b"
)


def snake_to_camel(name: str) -> str:
    parts = name.split("_")
    if not parts:
        return name
    out = [parts[0]]
    for part in parts[1:]:
        if part:
            out.append(part[0].upper() + part[1:])
    return "".join(out)


@dataclass(frozen=True)
class DynamicValue:
    """Placeholder for a runtime expression whose concrete value is unknown."""

    expr: str


@dataclass(frozen=True)
class CandidateValues:
    """Finite set of possible string literals a dynamic expression can produce."""

    expr: str
    values: tuple[str, ...]


@dataclass
class FieldDef:
    snake_name: str
    json_name: str
    type_name: str
    repeated: bool = False
    is_map: bool = False
    map_key_type: str = ""
    map_value_type: str = ""


@dataclass
class EnumDef:
    full_name: str
    values: dict[str, int] = field(default_factory=dict)
    reserved_names: set[str] = field(default_factory=set)


@dataclass
class MessageDef:
    full_name: str
    package: str
    fields_by_json: dict[str, FieldDef] = field(default_factory=dict)
    fields_by_snake: dict[str, FieldDef] = field(default_factory=dict)
    reserved_names: set[str] = field(default_factory=set)
    reserved_json_names: set[str] = field(default_factory=set)


@dataclass
class ExtractedCall:
    file: str
    line: int
    rpc_method: str
    payload: Any


class ProtoRegistry:
    def __init__(self) -> None:
        self.messages: dict[str, MessageDef] = {}
        self.enums: dict[str, EnumDef] = {}
        self.rpcs: dict[str, str] = {}  # "pkg.Service/Method" -> request full_name

    def load_directory(self, proto_root: pathlib.Path) -> None:
        if not proto_root.is_dir():
            raise FileNotFoundError(f"proto directory not found: {proto_root}")
        pending_rpcs: list[tuple[str, str, str]] = []
        for path in sorted(proto_root.rglob("*.proto")):
            self._parse_file(path, pending_rpcs)
        for rpc_key, pkg, req_type in pending_rpcs:
            resolved = self.resolve_type(req_type, pkg, ())
            self.rpcs[rpc_key] = resolved

    def resolve_type(
        self, type_name: str, package: str, enclosing_scopes: tuple[str, ...]
    ) -> str:
        clean = type_name.lstrip(".")
        if clean in SCALAR_TYPES or clean in WELL_KNOWN_TYPES:
            return clean
        if clean in self.messages or clean in self.enums:
            return clean
        # Search enclosing message scopes from innermost to outermost.
        for i in range(len(enclosing_scopes), 0, -1):
            prefix = ".".join(enclosing_scopes[:i])
            candidate = f"{package}.{prefix}.{clean}" if package else f"{prefix}.{clean}"
            if candidate in self.messages or candidate in self.enums:
                return candidate
        if package:
            candidate = f"{package}.{clean}"
            if candidate in self.messages or candidate in self.enums:
                return candidate
        return clean

    @staticmethod
    def _strip_comments(text: str) -> str:
        out: list[str] = []
        i = 0
        n = len(text)
        in_str: str | None = None
        while i < n:
            ch = text[i]
            if in_str is not None:
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
                out.append(ch)
                i += 1
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "/":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
                i += 2
                continue
            out.append(ch)
            i += 1
        return "".join(out)

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        tokens: list[str] = []
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch.isspace():
                i += 1
                continue
            if ch in ('"', "'"):
                quote = ch
                start = i
                i += 1
                while i < n:
                    if text[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if text[i] == quote:
                        i += 1
                        break
                    i += 1
                tokens.append(text[start:i])
                continue
            if ch in "{};()[]=,<>.":
                # Keep dotted identifiers together (e.g. google.protobuf.Duration)
                if ch == "." and tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_.]*$", tokens[-1]):
                    # Wait: only merge if next char starts an identifier
                    if i + 1 < n and (text[i + 1].isalpha() or text[i + 1] == "_"):
                        j = i + 1
                        while j < n and (text[j].isalnum() or text[j] in "_."):
                            j += 1
                        tokens[-1] = tokens[-1] + text[i:j]
                        i = j
                        continue
                tokens.append(ch)
                i += 1
                continue
            if ch.isalnum() or ch in "_-":
                start = i
                i += 1
                while i < n and (text[i].isalnum() or text[i] in "_.-"):
                    i += 1
                tokens.append(text[start:i])
                continue
            i += 1
        return tokens

    def _parse_file(
        self, path: pathlib.Path, pending_rpcs: list[tuple[str, str, str]]
    ) -> None:
        raw = path.read_text(encoding="utf-8")
        cleaned = self._strip_comments(raw)
        tokens = self._tokenize(cleaned)
        package = ""
        idx = 0
        n = len(tokens)
        while idx < n:
            tok = tokens[idx]
            if tok == "package" and idx + 1 < n:
                package = tokens[idx + 1]
                idx = self._skip_to_semi(tokens, idx + 2)
            elif tok == "service" and idx + 2 < n and tokens[idx + 2] == "{":
                svc_name = tokens[idx + 1]
                idx = self._parse_service(tokens, idx + 3, package, svc_name, pending_rpcs)
            elif tok == "message" and idx + 2 < n and tokens[idx + 2] == "{":
                msg_name = tokens[idx + 1]
                idx = self._parse_message(tokens, idx + 3, package, (msg_name,))
            elif tok == "enum" and idx + 2 < n and tokens[idx + 2] == "{":
                enum_name = tokens[idx + 1]
                idx = self._parse_enum(tokens, idx + 3, package, (enum_name,))
            else:
                idx += 1

    @staticmethod
    def _skip_to_semi(tokens: list[str], idx: int) -> int:
        depth = 0
        n = len(tokens)
        while idx < n:
            if tokens[idx] == "{":
                depth += 1
            elif tokens[idx] == "}":
                if depth == 0:
                    return idx + 1
                depth -= 1
            elif tokens[idx] == ";" and depth == 0:
                return idx + 1
            idx += 1
        return idx

    @staticmethod
    def _skip_block(tokens: list[str], idx: int) -> int:
        depth = 1
        n = len(tokens)
        while idx < n and depth > 0:
            if tokens[idx] == "{":
                depth += 1
            elif tokens[idx] == "}":
                depth -= 1
            idx += 1
        return idx

    def _parse_service(
        self,
        tokens: list[str],
        idx: int,
        package: str,
        svc_name: str,
        pending_rpcs: list[tuple[str, str, str]],
    ) -> int:
        n = len(tokens)
        while idx < n and tokens[idx] != "}":
            if tokens[idx] == "rpc" and idx + 1 < n:
                method_name = tokens[idx + 1]
                idx += 2
                if idx < n and tokens[idx] == "(":
                    idx += 1
                    if idx < n and tokens[idx] == "stream":
                        idx += 1
                    req_type = tokens[idx] if idx < n else ""
                    while idx < n and tokens[idx] != ")":
                        idx += 1
                    idx += 1  # skip ')'
                    rpc_key = f"{package}.{svc_name}/{method_name}" if package else f"{svc_name}/{method_name}"
                    if req_type:
                        pending_rpcs.append((rpc_key, package, req_type))
                # Skip returns (...) and optional { ... } or ;
                while idx < n and tokens[idx] not in (";", "{"):
                    idx += 1
                if idx < n and tokens[idx] == "{":
                    idx = self._skip_block(tokens, idx + 1)
                elif idx < n and tokens[idx] == ";":
                    idx += 1
            elif tokens[idx] == "option":
                idx = self._skip_to_semi(tokens, idx + 1)
            else:
                idx += 1
        return idx + 1

    def _parse_enum(
        self,
        tokens: list[str],
        idx: int,
        package: str,
        scope: tuple[str, ...],
    ) -> int:
        full_name = f"{package}.{'.'.join(scope)}" if package else ".".join(scope)
        enum_def = EnumDef(full_name=full_name)
        n = len(tokens)
        while idx < n and tokens[idx] != "}":
            tok = tokens[idx]
            if tok == "option":
                idx = self._skip_to_semi(tokens, idx + 1)
            elif tok == "reserved":
                idx += 1
                while idx < n and tokens[idx] != ";":
                    t = tokens[idx]
                    if len(t) >= 2 and t[0] in ('"', "'") and t[-1] == t[0]:
                        enum_def.reserved_names.add(t[1:-1])
                    idx += 1
                idx += 1
            elif idx + 2 < n and tokens[idx + 1] == "=":
                val_name = tok
                try:
                    val_num = int(tokens[idx + 2], 0)
                except ValueError:
                    val_num = 0
                enum_def.values[val_name] = val_num
                idx = self._skip_to_semi(tokens, idx + 3)
            else:
                idx += 1
        self.enums[full_name] = enum_def
        return idx + 1

    def _parse_message(
        self,
        tokens: list[str],
        idx: int,
        package: str,
        scope: tuple[str, ...],
    ) -> int:
        full_name = f"{package}.{'.'.join(scope)}" if package else ".".join(scope)
        msg_def = MessageDef(full_name=full_name, package=package)
        idx = self._parse_message_body(tokens, idx, package, scope, msg_def)
        self.messages[full_name] = msg_def
        return idx

    def _parse_message_body(
        self,
        tokens: list[str],
        idx: int,
        package: str,
        scope: tuple[str, ...],
        msg_def: MessageDef,
    ) -> int:
        n = len(tokens)
        while idx < n and tokens[idx] != "}":
            tok = tokens[idx]
            if tok == "message" and idx + 2 < n and tokens[idx + 2] == "{":
                nested = tokens[idx + 1]
                idx = self._parse_message(tokens, idx + 3, package, scope + (nested,))
            elif tok == "enum" and idx + 2 < n and tokens[idx + 2] == "{":
                nested = tokens[idx + 1]
                idx = self._parse_enum(tokens, idx + 3, package, scope + (nested,))
            elif tok == "oneof" and idx + 2 < n and tokens[idx + 2] == "{":
                idx = self._parse_message_body(tokens, idx + 3, package, scope, msg_def)
            elif tok == "option" or tok == "extensions":
                idx = self._skip_to_semi(tokens, idx + 1)
            elif tok == "reserved":
                idx += 1
                while idx < n and tokens[idx] != ";":
                    t = tokens[idx]
                    if len(t) >= 2 and t[0] in ('"', "'") and t[-1] == t[0]:
                        name = t[1:-1]
                        msg_def.reserved_names.add(name)
                        msg_def.reserved_json_names.add(snake_to_camel(name))
                    idx += 1
                idx += 1
            elif tok == "map" and idx + 1 < n and tokens[idx + 1] == "<":
                # map<K, V> field_name = N [options];
                k_type = tokens[idx + 2]
                # idx + 3 should be ','
                v_type = tokens[idx + 4]
                # idx + 5 should be '>'
                field_name = tokens[idx + 6]
                semi = self._skip_to_semi(tokens, idx + 7)
                json_name = self._extract_json_name(tokens[idx + 7 : semi], field_name)
                fdef = FieldDef(
                    snake_name=field_name,
                    json_name=json_name,
                    type_name=f"map<{k_type},{v_type}>",
                    is_map=True,
                    map_key_type=k_type,
                    map_value_type=v_type,
                )
                msg_def.fields_by_json[json_name] = fdef
                msg_def.fields_by_snake[field_name] = fdef
                idx = semi
            elif tok in ("optional", "repeated", "required") or (
                idx + 2 < n and tokens[idx + 2] == "="
            ):
                repeated = False
                if tok in ("optional", "repeated", "required"):
                    repeated = tok == "repeated"
                    idx += 1
                if idx + 2 >= n:
                    break
                type_name = tokens[idx]
                field_name = tokens[idx + 1]
                if tokens[idx + 2] != "=":
                    idx = self._skip_to_semi(tokens, idx + 1)
                    continue
                semi = self._skip_to_semi(tokens, idx + 3)
                json_name = self._extract_json_name(tokens[idx + 3 : semi], field_name)
                fdef = FieldDef(
                    snake_name=field_name,
                    json_name=json_name,
                    type_name=type_name,
                    repeated=repeated,
                )
                msg_def.fields_by_json[json_name] = fdef
                msg_def.fields_by_snake[field_name] = fdef
                idx = semi
            else:
                idx += 1
        return idx + 1

    @staticmethod
    def _extract_json_name(opt_tokens: list[str], snake_name: str) -> str:
        for i in range(len(opt_tokens) - 2):
            if opt_tokens[i] == "json_name" and opt_tokens[i + 1] == "=":
                val = opt_tokens[i + 2]
                if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
                    return val[1:-1]
        return snake_to_camel(snake_name)


# ---------------------------------------------------------------------------
# Payload validation against ProtoRegistry
# ---------------------------------------------------------------------------


def _message_scopes(msg: MessageDef) -> tuple[str, ...]:
    if msg.package and msg.full_name.startswith(msg.package + "."):
        rel = msg.full_name[len(msg.package) + 1 :]
    else:
        rel = msg.full_name
    return tuple(rel.split("."))


def validate_payload(
    registry: ProtoRegistry,
    rpc_method: str,
    payload: Any,
    location: str,
) -> list[str]:
    errors: list[str] = []
    if rpc_method not in registry.rpcs:
        return [f"{location}: unknown Connect RPC method '{rpc_method}'"]
    req_type_name = registry.rpcs[rpc_method]
    req_msg = registry.messages.get(req_type_name)
    if req_msg is None:
        return [f"{location}: request message '{req_type_name}' for '{rpc_method}' not found in proto/"]
    if isinstance(payload, DynamicValue):
        return [f"{location}: could not statically inspect payload for '{rpc_method}' ({payload.expr})"]
    if not isinstance(payload, dict):
        return [f"{location}: payload for '{rpc_method}' must be a JSON object, got {type(payload).__name__}"]

    _validate_message(registry, req_msg, payload, location, path="", errors=errors)

    # Required nested message checks for RPCs with canonical workload envelopes.
    if rpc_method == "codewire.v1.EnvironmentService/CreateEnvironment":
        has_workload_source = any(
            k in payload for k in ("projectSpec", "presetId", "sourceSnapshotId", "importSpec")
        )
        if not has_workload_source:
            errors.append(
                f"{location}: {rpc_method} missing required nested 'projectSpec' "
                f"(or presetId/sourceSnapshotId/importSpec)"
            )

    return errors


def _validate_message(
    registry: ProtoRegistry,
    msg: MessageDef,
    obj: dict[str, Any],
    location: str,
    path: str,
    errors: list[str],
) -> None:
    scopes = _message_scopes(msg)
    for key, val in obj.items():
        field_path = f"{path}.{key}" if path else key
        if key in msg.reserved_json_names or key in msg.reserved_names:
            errors.append(
                f"{location}: reserved field '{field_path}' in {msg.full_name}"
            )
            continue
        fdef = msg.fields_by_json.get(key)
        if fdef is None:
            if key in msg.fields_by_snake:
                canonical = msg.fields_by_snake[key].json_name
                errors.append(
                    f"{location}: non-canonical snake_case field '{field_path}' in {msg.full_name} "
                    f"(use camelCase '{canonical}')"
                )
            else:
                errors.append(
                    f"{location}: unknown field '{field_path}' in {msg.full_name}"
                )
            continue

        _validate_field_value(registry, msg, scopes, fdef, val, location, field_path, errors)


def _validate_field_value(
    registry: ProtoRegistry,
    msg: MessageDef,
    scopes: tuple[str, ...],
    fdef: FieldDef,
    val: Any,
    location: str,
    field_path: str,
    errors: list[str],
) -> None:
    if val is None or isinstance(val, DynamicValue):
        return
    if fdef.is_map:
        if isinstance(val, CandidateValues):
            return
        if not isinstance(val, dict):
            errors.append(
                f"{location}: map field '{field_path}' expects JSON object, got {type(val).__name__}"
            )
            return
        val_type = registry.resolve_type(fdef.map_value_type, msg.package, scopes)
        for mk, mv in val.items():
            _validate_single_value(
                registry, val_type, mv, location, f"{field_path}[{mk!r}]", errors
            )
        return

    resolved = registry.resolve_type(fdef.type_name, msg.package, scopes)
    if fdef.repeated:
        if isinstance(val, CandidateValues):
            return
        if not isinstance(val, list):
            errors.append(
                f"{location}: repeated field '{field_path}' expects JSON array, got {type(val).__name__}"
            )
            return
        for idx, elem in enumerate(val):
            _validate_single_value(
                registry, resolved, elem, location, f"{field_path}[{idx}]", errors
            )
        return

    _validate_single_value(registry, resolved, val, location, field_path, errors)


def _validate_single_value(
    registry: ProtoRegistry,
    resolved_type: str,
    val: Any,
    location: str,
    field_path: str,
    errors: list[str],
) -> None:
    if val is None or isinstance(val, DynamicValue):
        return

    if resolved_type in registry.enums:
        enum_def = registry.enums[resolved_type]
        if isinstance(val, CandidateValues):
            for candidate in val.values:
                if candidate not in enum_def.values:
                    errors.append(
                        f"{location}: invalid enum value {candidate!r} for '{field_path}' "
                        f"({enum_def.full_name}, from {val.expr}); expected one of "
                        f"{sorted(enum_def.values)}"
                    )
            return
        if isinstance(val, str):
            if val not in enum_def.values:
                errors.append(
                    f"{location}: invalid enum literal {val!r} for '{field_path}' "
                    f"({enum_def.full_name}); expected one of {sorted(enum_def.values)}"
                )
            return
        if isinstance(val, int) and not isinstance(val, bool):
            if val not in enum_def.values.values():
                errors.append(
                    f"{location}: invalid numeric enum value {val} for '{field_path}' ({enum_def.full_name})"
                )
            return
        errors.append(
            f"{location}: enum field '{field_path}' ({enum_def.full_name}) expects string or int, got {type(val).__name__}"
        )
        return

    if resolved_type in registry.messages:
        if isinstance(val, CandidateValues):
            errors.append(
                f"{location}: message field '{field_path}' ({resolved_type}) expects JSON object, got string"
            )
            return
        if not isinstance(val, dict):
            errors.append(
                f"{location}: message field '{field_path}' ({resolved_type}) expects JSON object, got {type(val).__name__}"
            )
            return
        _validate_message(registry, registry.messages[resolved_type], val, location, field_path, errors)
        return

    if resolved_type in WELL_KNOWN_TYPES:
        if resolved_type in ("google.protobuf.Duration", "google.protobuf.Timestamp", "google.protobuf.FieldMask"):
            if isinstance(val, (dict, list, bool)):
                errors.append(
                    f"{location}: {resolved_type} field '{field_path}' expects string, got {type(val).__name__}"
                )
        elif resolved_type in ("google.protobuf.Struct", "google.protobuf.Empty"):
            if not isinstance(val, (dict, CandidateValues)):
                errors.append(
                    f"{location}: {resolved_type} field '{field_path}' expects JSON object, got {type(val).__name__}"
                )
        return

    if resolved_type in SCALAR_TYPES:
        if isinstance(val, CandidateValues):
            return
        if resolved_type == "bool" and not isinstance(val, bool):
            errors.append(
                f"{location}: bool field '{field_path}' expects boolean, got {type(val).__name__}"
            )
        elif resolved_type in ("string", "bytes") and isinstance(val, (dict, list, bool)):
            errors.append(
                f"{location}: {resolved_type} field '{field_path}' expects string, got {type(val).__name__}"
            )
        elif resolved_type in INT_TYPES:
            if isinstance(val, (dict, list, bool)):
                errors.append(
                    f"{location}: {resolved_type} field '{field_path}' expects integer, got {type(val).__name__}"
                )
        elif resolved_type in FLOAT_TYPES:
            if isinstance(val, (dict, list, bool)):
                errors.append(
                    f"{location}: {resolved_type} field '{field_path}' expects number, got {type(val).__name__}"
                )


# ---------------------------------------------------------------------------
# Minimal jq object constructor parser (for shell smoke scripts)
# ---------------------------------------------------------------------------


class _JqParser:
    def __init__(self, expr: str, var_bindings: dict[str, Any]) -> None:
        self.expr = expr
        self.pos = 0
        self.n = len(expr)
        self.var_bindings = var_bindings

    def _skip_ws(self) -> None:
        while self.pos < self.n and self.expr[self.pos].isspace():
            self.pos += 1

    def parse(self) -> Any:
        self._skip_ws()
        val = self._parse_value()
        self._skip_ws()
        return val

    def _parse_value(self) -> Any:
        self._skip_ws()
        if self.pos >= self.n:
            return DynamicValue("eof")
        ch = self.expr[self.pos]
        if ch == "{":
            return self._parse_object()
        if ch == "[":
            return self._parse_array()
        if ch == '"':
            return self._parse_string()
        if ch == "$":
            return self._parse_var()
        if ch == "-" or ch.isdigit():
            return self._parse_number()
        if self.expr.startswith("true", self.pos) and self._word_boundary(self.pos + 4):
            self.pos += 4
            return True
        if self.expr.startswith("false", self.pos) and self._word_boundary(self.pos + 5):
            self.pos += 5
            return False
        if self.expr.startswith("null", self.pos) and self._word_boundary(self.pos + 4):
            self.pos += 4
            return None
        # Fallback: consume an arbitrary jq expression up to ',' '}' ']'
        start = self.pos
        depth = 0
        while self.pos < self.n:
            c = self.expr[self.pos]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c == "," and depth == 0:
                break
            self.pos += 1
        return DynamicValue(self.expr[start : self.pos].strip())

    def _word_boundary(self, idx: int) -> bool:
        return idx >= self.n or not (self.expr[idx].isalnum() or self.expr[idx] == "_")

    def _parse_object(self) -> dict[str, Any]:
        assert self.expr[self.pos] == "{"
        self.pos += 1
        obj: dict[str, Any] = {}
        while True:
            self._skip_ws()
            if self.pos >= self.n:
                break
            if self.expr[self.pos] == "}":
                self.pos += 1
                break
            before = self.pos
            if self.expr[self.pos] == '"':
                key = self._parse_string()
            else:
                start = self.pos
                while self.pos < self.n and (
                    self.expr[self.pos].isalnum() or self.expr[self.pos] in "_-"
                ):
                    self.pos += 1
                key = self.expr[start : self.pos]
            self._skip_ws()
            if self.pos < self.n and self.expr[self.pos] == ":":
                self.pos += 1
                val = self._parse_value()
            else:
                val = DynamicValue(f".{key}")
            if key:
                obj[key] = val
            self._skip_ws()
            if self.pos < self.n and self.expr[self.pos] == ",":
                self.pos += 1
            elif self.pos == before:
                # Guarantee forward progress on unrecognized jq syntax.
                self.pos += 1
        return obj

    def _parse_array(self) -> list[Any]:
        assert self.expr[self.pos] == "["
        self.pos += 1
        arr: list[Any] = []
        while True:
            self._skip_ws()
            if self.pos >= self.n:
                break
            if self.expr[self.pos] == "]":
                self.pos += 1
                break
            before = self.pos
            arr.append(self._parse_value())
            self._skip_ws()
            if self.pos < self.n and self.expr[self.pos] == ",":
                self.pos += 1
            elif self.pos == before:
                self.pos += 1
        return arr

    def _parse_string(self) -> str:
        assert self.expr[self.pos] == '"'
        start = self.pos
        self.pos += 1
        while self.pos < self.n:
            c = self.expr[self.pos]
            if c == "\\" and self.pos + 1 < self.n:
                self.pos += 2
                continue
            if c == '"':
                self.pos += 1
                raw = self.expr[start : self.pos]
                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    return raw[1:-1]
            self.pos += 1
        return self.expr[start + 1 :]

    def _parse_var(self) -> Any:
        assert self.expr[self.pos] == "$"
        start = self.pos
        self.pos += 1
        while self.pos < self.n and (self.expr[self.pos].isalnum() or self.expr[self.pos] == "_"):
            self.pos += 1
        name = self.expr[start + 1 : self.pos]
        if name in self.var_bindings:
            return self.var_bindings[name]
        return DynamicValue("$" + name)

    def _parse_number(self) -> int | float:
        start = self.pos
        if self.expr[self.pos] == "-":
            self.pos += 1
        while self.pos < self.n and self.expr[self.pos].isdigit():
            self.pos += 1
        is_float = False
        if self.pos < self.n and self.expr[self.pos] == ".":
            is_float = True
            self.pos += 1
            while self.pos < self.n and self.expr[self.pos].isdigit():
                self.pos += 1
        num_str = self.expr[start : self.pos]
        return float(num_str) if is_float else int(num_str)


# ---------------------------------------------------------------------------
# Python script extractor
# ---------------------------------------------------------------------------


def _ast_to_value(node: ast.AST, env: dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Dict):
        out: dict[str, Any] = {}
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                out[k.value] = _ast_to_value(v, env)
        return out
    if isinstance(node, ast.List) or isinstance(node, ast.Tuple):
        return [_ast_to_value(e, env) for e in node.elts]
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        return DynamicValue(node.id)
    if isinstance(node, ast.JoinedStr):
        return DynamicValue("f-string")
    return DynamicValue(ast.unparse(node) if hasattr(ast, "unparse") else type(node).__name__)


def _iter_shallow_exprs(stmt: ast.stmt) -> list[ast.AST]:
    """Return direct expression subtrees of a statement without descending into child blocks."""
    exprs: list[ast.AST] = []
    if isinstance(stmt, (ast.If, ast.While)):
        exprs.append(stmt.test)
    elif isinstance(stmt, ast.For):
        exprs.append(stmt.iter)
    elif isinstance(stmt, ast.With):
        for item in stmt.items:
            exprs.append(item.context_expr)
    elif isinstance(stmt, ast.Try):
        pass
    elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        pass
    else:
        exprs.append(stmt)
    return exprs


def extract_python_calls(rel_path: str, text: str) -> tuple[list[ExtractedCall], list[str]]:
    calls: list[ExtractedCall] = []
    errors: list[str] = []
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError as exc:
        return [], [f"{rel_path}:{exc.lineno}: syntax error: {exc.msg}"]

    matched_lines: set[int] = set()

    def walk_scope(stmts: list[ast.stmt], outer_env: dict[str, Any]) -> None:
        env = dict(outer_env)
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                walk_scope(stmt.body, env)
                continue
            if isinstance(stmt, ast.ClassDef):
                walk_scope(stmt.body, env)
                continue
            if isinstance(stmt, ast.Assign):
                val = _ast_to_value(stmt.value, env)
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        env[target.id] = val
                    elif (
                        isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Name)
                        and isinstance(target.slice, ast.Constant)
                        and isinstance(target.slice.value, str)
                    ):
                        existing = env.get(target.value.id)
                        if isinstance(existing, dict):
                            existing = dict(existing)
                            existing[target.slice.value] = val
                            env[target.value.id] = existing
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                env[stmt.target.id] = _ast_to_value(stmt.value, env)

            # Inspect RPC calls only in this statement's direct expressions (child
            # statement blocks are walked below with their own scoped env).
            for expr_root in _iter_shallow_exprs(stmt):
                for sub in ast.walk(expr_root):
                    if isinstance(sub, ast.Call):
                        for idx, arg in enumerate(sub.args):
                            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                                m = RPC_METHOD_RE.fullmatch(arg.value.strip())
                                if m:
                                    rpc_method = f"{m.group(1)}/{m.group(2)}"
                                    payload_node: ast.AST | None = None
                                    if idx + 1 < len(sub.args):
                                        payload_node = sub.args[idx + 1]
                                    else:
                                        for kw in sub.keywords:
                                            if kw.arg in ("payload", "body", "request", "data"):
                                                payload_node = kw.value
                                                break
                                    payload = (
                                        _ast_to_value(payload_node, env)
                                        if payload_node is not None
                                        else DynamicValue("missing-payload-arg")
                                    )
                                    calls.append(
                                        ExtractedCall(
                                            file=rel_path,
                                            line=sub.lineno,
                                            rpc_method=rpc_method,
                                            payload=payload,
                                        )
                                    )
                                    matched_lines.add(arg.lineno)

            # Recurse into nested compound statements while propagating env.
            for attr in ("body", "orelse", "finalbody"):
                child_stmts = getattr(stmt, attr, None)
                if isinstance(child_stmts, list) and child_stmts and isinstance(child_stmts[0], ast.stmt):
                    walk_scope(child_stmts, env)
            if isinstance(stmt, ast.Try):
                for handler in stmt.handlers:
                    walk_scope(handler.body, env)

    walk_scope(tree.body, {})

    # Coverage check: ensure no RPC string literal in executable code was missed.
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if RPC_METHOD_RE.fullmatch(node.value.strip()) and node.lineno not in matched_lines:
                errors.append(
                    f"{rel_path}:{node.lineno}: Connect RPC literal {node.value!r} was not associated with a payload call"
                )

    return calls, errors


# ---------------------------------------------------------------------------
# Shell script extractor
# ---------------------------------------------------------------------------


def _join_shell_continuations(text: str) -> list[tuple[int, str]]:
    """Join backslash-continued lines, returning (first_line_number, joined_text)."""
    lines = text.splitlines()
    out: list[tuple[int, str]] = []
    i = 0
    n = len(lines)
    while i < n:
        start_ln = i + 1
        buf = lines[i]
        while buf.rstrip().endswith("\\") and i + 1 < n:
            buf = buf.rstrip()[:-1] + " " + lines[i + 1].lstrip()
            i += 1
        out.append((start_ln, buf))
        i += 1
    return out


def _join_multiline_single_quotes(logical_lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Join multi-line jq expressions enclosed in single quotes (e.g. jq -n '...\\n...')."""
    out: list[tuple[int, str]] = []
    i = 0
    n = len(logical_lines)
    while i < n:
        ln, line = logical_lines[i]
        stripped = line.lstrip()
        if stripped.startswith("#"):
            out.append((ln, line))
            i += 1
            continue
        # Only join multi-line single-quoted blocks when the line invokes jq so
        # heredocs and multi-line double-quoted strings do not swallow lines.
        if re.search(r"\bjq\b", stripped) and _has_unclosed_single_quote(line):
            buf = line
            i += 1
            while i < n:
                buf += "\n" + logical_lines[i][1]
                if not _has_unclosed_single_quote(buf):
                    i += 1
                    break
                i += 1
            out.append((ln, buf))
        else:
            out.append((ln, line))
            i += 1
    return out


def _has_unclosed_single_quote(s: str) -> bool:
    in_sq = False
    in_dq = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_sq:
            if ch == "'":
                in_sq = False
        elif in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "#":
                break
            if ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
        i += 1
    return in_sq


def _extract_shell_functions(text: str) -> dict[str, str]:
    """Map shell function name -> body text for resolving helper enum mappers."""
    funcs: dict[str, str] = {}
    lines = text.splitlines()
    i = 0
    n = len(lines)
    fn_re = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{")
    while i < n:
        m = fn_re.match(lines[i])
        if m:
            name = m.group(1)
            body_lines = [lines[i]]
            i += 1
            while i < n and not re.match(r"^\}\s*$", lines[i]):
                body_lines.append(lines[i])
                i += 1
            if i < n:
                body_lines.append(lines[i])
            funcs[name] = "\n".join(body_lines)
        i += 1
    return funcs


def _extract_function_printf_literals(fn_body: str) -> tuple[str, ...]:
    vals: list[str] = []
    for m in re.finditer(r"""\bprintf\s+(['"])([^'"]+)\1""", fn_body):
        val = m.group(2)
        if "%" not in val and val not in vals:
            vals.append(val)
    return tuple(vals)


def _resolve_shell_arg(
    raw_val: str,
    shell_vars: dict[str, Any],
    func_literals: dict[str, tuple[str, ...]],
) -> Any:
    val = raw_val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        val = val[1:-1]
    # Literal without shell variable expansion
    if "$" not in val and "`" not in val:
        return val
    # Exact variable reference like "$tier_enum" or "${SMOKE_ISOLATION_TIER}"
    m = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", val)
    if m:
        var_name = m.group(1)
        if var_name in shell_vars:
            return shell_vars[var_name]
    return DynamicValue(raw_val)


def _parse_jq_invocation(
    cmd_text: str,
    shell_vars: dict[str, Any],
    func_literals: dict[str, tuple[str, ...]],
) -> Any | None:
    """Parse a `jq -n ... '<expr>'` command into a Python dict/list/value."""
    try:
        tokens = shlex.split(cmd_text, posix=True)
    except ValueError:
        return None
    # Locate 'jq'
    jq_idx = None
    for i, t in enumerate(tokens):
        if t == "jq":
            jq_idx = i
            break
    if jq_idx is None:
        return None
    bindings: dict[str, Any] = {}
    i = jq_idx + 1
    jq_expr: str | None = None
    has_null_input = False
    while i < len(tokens):
        t = tokens[i]
        if t in ("--arg", "--argjson") and i + 2 < len(tokens):
            var_name = tokens[i + 1]
            raw_arg = tokens[i + 2]
            if t == "--argjson":
                try:
                    bindings[var_name] = json.loads(raw_arg)
                except json.JSONDecodeError:
                    bindings[var_name] = _resolve_shell_arg(raw_arg, shell_vars, func_literals)
            else:
                bindings[var_name] = _resolve_shell_arg(raw_arg, shell_vars, func_literals)
            i += 3
            continue
        if t.startswith("-"):
            if "n" in t and not t.startswith("--"):
                has_null_input = True
            elif t == "--null-input":
                has_null_input = True
            i += 1
            continue
        if jq_expr is None:
            jq_expr = t
        i += 1
    if not has_null_input or jq_expr is None:
        return None
    return _JqParser(jq_expr, bindings).parse()


def _extract_inline_jq(
    arg: str,
    shell_vars: dict[str, Any],
    func_literals: dict[str, tuple[str, ...]],
) -> Any | None:
    stripped = arg.strip()
    if stripped.startswith('"') and stripped.endswith('"'):
        stripped = stripped[1:-1]
    if stripped.startswith("$(") and stripped.endswith(")"):
        inner = stripped[2:-1].strip()
        if inner.startswith("jq "):
            return _parse_jq_invocation(inner, shell_vars, func_literals)
    return None


def _is_non_rpc_statement(line: str) -> bool:
    s = line.lstrip()
    if not s or s.startswith("#"):
        return True
    # Pure logging / error / printf / echo lines
    if re.match(r"^(printf|echo|die|log)\b", s):
        return True
    return False


def extract_shell_calls(rel_path: str, text: str) -> tuple[list[ExtractedCall], list[str]]:
    calls: list[ExtractedCall] = []
    errors: list[str] = []

    funcs = _extract_shell_functions(text)
    func_literals = {
        name: _extract_function_printf_literals(body) for name, body in funcs.items()
    }

    logical = _join_multiline_single_quotes(_join_shell_continuations(text))

    # Track shell variable values (string literals, CandidateValues, or parsed JSON payloads).
    shell_vars: dict[str, Any] = {}
    payload_vars: dict[str, Any] = {}

    for ln, line in logical:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Track jq payload assigned to variable:
        #   body="$(jq -nc ... '{...}')"
        m_jq_assign = re.match(
            r"""^(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)=["']?\$\((jq\b.*)\)["']?\s*$""",
            stripped,
            re.DOTALL,
        )
        if m_jq_assign:
            target_var = m_jq_assign.group(1)
            parsed = _parse_jq_invocation(m_jq_assign.group(2), shell_vars, func_literals)
            if parsed is not None:
                payload_vars[target_var] = parsed
            continue

        # Track default/literal variable assignments:
        #   FOO="${FOO:-standard}"  or  FOO="bar"  or  tier_enum="$(fn ...)"
        m_default = re.match(
            r"""^(?:local\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=["']?\$\{\1:-([^}"']+)\}["']?\s*$""",
            stripped,
        )
        if m_default:
            shell_vars[m_default.group(1)] = m_default.group(2)
            continue

        m_fn_assign = re.match(
            r"""^(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)=["']?\$\(([A-Za-z_][A-Za-z0-9_]*)\b[^)]*\)["']?\s*$""",
            stripped,
        )
        if m_fn_assign:
            var_name, fn_name = m_fn_assign.group(1), m_fn_assign.group(2)
            if fn_name in func_literals and func_literals[fn_name]:
                shell_vars[var_name] = CandidateValues(
                    expr=f"{fn_name}(...)", values=func_literals[fn_name]
                )
                continue

        m_lit_assign = re.match(
            r"""^(?:local\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=['"]([^'"$]+)['"]\s*$""",
            stripped,
        )
        if m_lit_assign:
            shell_vars[m_lit_assign.group(1)] = m_lit_assign.group(2)
            continue

        # Track jq payload redirected to file variable:
        #   jq -n ... '{...}' >"$payload"
        m_jq_redir = re.search(r""">\s*["']?\$(\{?[A-Za-z_][A-Za-z0-9_]*\}?)["']?\s*$""", stripped)
        if m_jq_redir and re.match(r"^jq\b", stripped):
            target_var = m_jq_redir.group(1).strip("{}")
            jq_cmd = stripped[: m_jq_redir.start()].strip()
            parsed = _parse_jq_invocation(jq_cmd, shell_vars, func_literals)
            if parsed is not None:
                payload_vars[target_var] = parsed
            continue

        # Skip pure logging/printf/die lines from RPC detection.
        if _is_non_rpc_statement(stripped):
            continue

        # Detect two-arg Connect RPC call:
        #   <helper> codewire.v1.Service Method "$payload_file" ...
        m_two = RPC_TWO_ARG_RE.search(stripped)
        if m_two:
            rpc_method = f"{m_two.group(1)}/{m_two.group(2)}"
            rest = stripped[m_two.end() :].strip()
            payload = _resolve_shell_payload_arg(rest, payload_vars, shell_vars, func_literals)
            calls.append(ExtractedCall(file=rel_path, line=ln, rpc_method=rpc_method, payload=payload))
            continue

        # Detect slash-form Connect RPC call:
        #   call codewire.v1.OrganizationService/ListOrganizations '{}'
        #   call_status codewire.v1.EnvironmentService/DeleteEnvironment "$body"
        #   connect_call codewire.console.v1.BillingService/UpdateAutoTopUp "$(jq -nc ...)"
        m_slash = RPC_METHOD_RE.search(stripped)
        if m_slash:
            # Skip pure path-constant definitions like BIND_PATH="/codewire.internal.v1..."
            if re.match(r"""^[A-Za-z_][A-Za-z0-9_]*=['"]?/?codewire\.""", stripped):
                continue
            rpc_method = f"{m_slash.group(1)}/{m_slash.group(2)}"
            rest = stripped[m_slash.end() :].strip()
            payload = _resolve_shell_payload_arg(rest, payload_vars, shell_vars, func_literals)
            calls.append(ExtractedCall(file=rel_path, line=ln, rpc_method=rpc_method, payload=payload))
            continue

    # Also check raw HTTP/TLS inline JSON probes paired with BIND_PATH in bash scripts
    # (e.g. prove-dev-workspace-binding.sh sending {"waitSeconds":0} to BindWorkspace).
    if "BIND_PATH" in shell_vars:
        bind_match = RPC_METHOD_RE.fullmatch(str(shell_vars["BIND_PATH"]).strip())
        if bind_match:
            bind_rpc = f"{bind_match.group(1)}/{bind_match.group(2)}"
            for ln, line in enumerate(text.splitlines(), start=1):
                m_body = re.search(r"""body\s*=\s*b?'(\{[^']*\})'""", line)
                if m_body:
                    try:
                        parsed_body = json.loads(m_body.group(1))
                    except json.JSONDecodeError as exc:
                        errors.append(f"{rel_path}:{ln}: invalid inline JSON body: {exc}")
                        continue
                    calls.append(
                        ExtractedCall(
                            file=rel_path,
                            line=ln,
                            rpc_method=bind_rpc,
                            payload=parsed_body,
                        )
                    )

    return calls, errors


def _split_first_shell_arg(rest: str) -> str:
    """Return the first shell argument token from `rest`, preserving $(...) groups."""
    s = rest.lstrip()
    if not s:
        return ""
    i = 0
    n = len(s)
    in_sq = False
    in_dq = False
    sub_depth = 0
    while i < n:
        ch = s[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = not in_dq
            i += 1
            continue
        if ch == "$" and i + 1 < n and s[i + 1] == "(":
            sub_depth += 1
            i += 2
            continue
        if ch == ")" and sub_depth > 0:
            sub_depth -= 1
            i += 1
            continue
        if not in_dq and sub_depth == 0 and (ch.isspace() or ch in "|;&)"):
            break
        i += 1
    return s[:i]


def _resolve_shell_payload_arg(
    rest: str,
    payload_vars: dict[str, Any],
    shell_vars: dict[str, Any],
    func_literals: dict[str, tuple[str, ...]],
) -> Any:
    arg = _split_first_shell_arg(rest)
    if not arg:
        return DynamicValue("missing-payload-arg")

    # Inline jq subshell: "$(jq -nc ...)"
    inline = _extract_inline_jq(arg, shell_vars, func_literals)
    if inline is not None:
        return inline

    # Inline JSON literal: '{}' or '{"a": 1}'
    unquoted = arg
    if len(unquoted) >= 2 and unquoted[0] == unquoted[-1] and unquoted[0] in ("'", '"'):
        unquoted = unquoted[1:-1]
    if unquoted.startswith("{") and unquoted.endswith("}"):
        try:
            return json.loads(unquoted)
        except json.JSONDecodeError:
            pass

    # Variable reference: "$payload" or "$body" or "$org_body"
    m_var = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", unquoted)
    if m_var:
        vname = m_var.group(1)
        if vname in payload_vars:
            return payload_vars[vname]
        return DynamicValue(f"unresolved ${vname}")

    return DynamicValue(arg)


# ---------------------------------------------------------------------------
# Tree verification & JSONL dry-run verification
# ---------------------------------------------------------------------------


def verify_scripts_tree(
    proto_root: pathlib.Path,
    scripts_root: pathlib.Path,
    repo_root: pathlib.Path,
    verbose: bool = False,
) -> tuple[int, list[str]]:
    registry = ProtoRegistry()
    registry.load_directory(proto_root)

    errors: list[str] = []
    checked = 0

    for path in sorted(scripts_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root).as_posix()
        # Exclude test harnesses themselves (they contain intentional negative fixtures).
        if "/tests/" in f"/{rel}":
            continue
        if path.suffix not in (".sh", ".py"):
            continue

        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix == ".py":
            calls, extract_errors = extract_python_calls(rel, text)
        else:
            calls, extract_errors = extract_shell_calls(rel, text)
        errors.extend(extract_errors)

        for call in calls:
            checked += 1
            loc = f"{call.file}:{call.line}"
            if verbose:
                print(f"CHECK {loc} -> {call.rpc_method}")
            errors.extend(validate_payload(registry, call.rpc_method, call.payload, loc))

    return checked, errors


def verify_jsonl_fixtures(
    proto_root: pathlib.Path,
    jsonl_path: pathlib.Path,
) -> tuple[int, list[str]]:
    registry = ProtoRegistry()
    registry.load_directory(proto_root)

    errors: list[str] = []
    checked = 0
    for ln, raw in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"{jsonl_path}:{ln}: invalid JSONL record: {exc}")
            continue
        rpc = record.get("rpc")
        payload = record.get("payload")
        if not isinstance(rpc, str):
            errors.append(f"{jsonl_path}:{ln}: JSONL record missing string 'rpc' key")
            continue
        checked += 1
        errors.extend(validate_payload(registry, rpc, payload, f"{jsonl_path}:{ln}"))
    return checked, errors


def main(argv: list[str] | None = None) -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(
        description="Verify Connect RPC JSON payloads in scripts/runtime/ against proto/ definitions."
    )
    parser.add_argument(
        "--proto-root",
        type=pathlib.Path,
        default=repo_root / "proto" / "codewire",
        help="Root directory of proto definitions (default: proto/codewire)",
    )
    parser.add_argument(
        "--scripts-root",
        type=pathlib.Path,
        default=repo_root / "scripts" / "runtime",
        help="Root directory of runtime scripts to inspect (default: scripts/runtime)",
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=repo_root,
        help="Repository root for relative display paths",
    )
    parser.add_argument(
        "--validate-jsonl",
        type=pathlib.Path,
        default=None,
        help="Validate a JSONL file of {'rpc': ..., 'payload': ...} dry-run fixtures instead of scanning scripts/",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print every validated RPC call site",
    )
    args = parser.parse_args(argv)

    if args.validate_jsonl is not None:
        checked, errors = verify_jsonl_fixtures(args.proto_root, args.validate_jsonl)
    else:
        checked, errors = verify_scripts_tree(
            args.proto_root, args.scripts_root, args.repo_root, verbose=args.verbose
        )

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        print(
            f"verify-smoke-rpc-proto: FAILED ({len(errors)} error(s) across {checked} Connect RPC payload(s))",
            file=sys.stderr,
        )
        return 1

    if checked == 0:
        print("verify-smoke-rpc-proto: FAILED (0 Connect RPC payloads discovered)", file=sys.stderr)
        return 1

    print(f"verify-smoke-rpc-proto: OK ({checked} Connect RPC payload(s) validated against proto/)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
