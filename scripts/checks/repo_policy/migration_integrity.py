"""Static PostgreSQL migration and org-deletion FK integrity check (#6990).

Catches migration numbering gaps/duplicates, mismatched migrate.rs SHA-384
checksums, and newly introduced foreign keys referencing organizations,
environment_presets, or environments that are missing from
crates/codewire-server-core/tests/org_deletion_lifecycle.rs — in <0.5 s without
starting PostgreSQL.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .shared import ROOT, argparse

MIGRATIONS_DIR = Path("crates/codewire-server-core/migrations")
MIGRATE_RS = Path("crates/codewire-server-core/src/migrate.rs")
ORG_DELETION_TEST = Path("crates/codewire-server-core/tests/org_deletion_lifecycle.rs")
GUARDED_TARGETS = ("organizations", "environment_presets", "environments")

FILENAME_RE = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")
CONST_RE = re.compile(r'const\s+(APPLIED_[A-Z0-9_]+_CHECKSUM)\s*:\s*&str\s*=\s*"([0-9a-f]{96})"\s*;')
ENTRY_RE = re.compile(r"\(\s*(\d+)\s*,\s*(APPLIED_[A-Z0-9_]+_CHECKSUM)\s*\)")

# SQL statement parsers for static FK extraction.
SQL_COMMENT_LINE_RE = re.compile(r"--[^\n]*")
SQL_COMMENT_BLOCK_RE = re.compile(r"/\*.*?\*/", re.S)
CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)\s*\(",
    re.I,
)
ALTER_TABLE_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:public\.)?([a-z_][a-z0-9_]*)\b",
    re.I,
)
DROP_TABLE_RE = re.compile(
    r"\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)\b",
    re.I,
)
REF_RE = re.compile(
    r"\bREFERENCES\s+(?:public\.)?(organizations|environment_presets|environments)\b"
    r"(?:\s*\([^)]*\))?"
    r"(?:\s+ON\s+UPDATE\s+(?:NO\s+ACTION|RESTRICT|CASCADE|SET\s+NULL|SET\s+DEFAULT))*"
    r"(?:\s+ON\s+DELETE\s+(NO\s+ACTION|RESTRICT|CASCADE|SET\s+NULL|SET\s+DEFAULT))?",
    re.I,
)


def _strip_sql_comments(sql: str) -> str:
    sql = SQL_COMMENT_BLOCK_RE.sub(" ", sql)
    return SQL_COMMENT_LINE_RE.sub("", sql)


def _norm_delete_action(raw: str | None) -> str:
    if not raw:
        return "no_action"
    return re.sub(r"\s+", "_", raw.strip().lower())


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int]:
    depth = 0
    in_single = False
    i = open_idx
    while i < len(text):
        ch = text[i]
        if ch == "'" and not in_single:
            in_single = True
        elif ch == "'" and in_single:
            if i + 1 < len(text) and text[i + 1] == "'":
                i += 1
            else:
                in_single = False
        elif not in_single:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : i], i + 1
        i += 1
    return text[open_idx + 1 :], len(text)


def extract_sql_fks(migration_files: list[tuple[int, str, bytes]]) -> dict[str, set[str]]:
    """Return {target_table: set('table:delete_action')} inferred from migrations."""
    # Map target -> table -> set(actions)
    refs: dict[str, dict[str, set[str]]] = {t: {} for t in GUARDED_TARGETS}
    for _ver, _name, raw in migration_files:
        clean = _strip_sql_comments(raw.decode("utf-8"))
        # Remove dollar-quoted function bodies so SQL inside functions doesn't look like DDL.
        clean = re.sub(r"\$[a-zA-Z0-9_]*\$.*?\$[a-zA-Z0-9_]*\$", "''", clean, flags=re.S)
        for stmt in clean.split(";"):
            stmt_s = stmt.strip()
            if not stmt_s:
                continue
            m_drop = DROP_TABLE_RE.search(stmt_s)
            if m_drop:
                dropped = m_drop.group(1).lower()
                for target in GUARDED_TARGETS:
                    refs[target].pop(dropped, None)
                continue
            m_create = CREATE_TABLE_RE.search(stmt_s)
            if m_create:
                table = m_create.group(1).lower()
                body, _ = _extract_balanced_parens(stmt_s, m_create.end() - 1)
                for m_ref in REF_RE.finditer(body):
                    target = m_ref.group(1).lower()
                    action = _norm_delete_action(m_ref.group(2))
                    refs[target].setdefault(table, set()).add(action)
                continue
            m_alter = ALTER_TABLE_RE.search(stmt_s)
            if m_alter:
                table = m_alter.group(1).lower()
                rest = stmt_s[m_alter.end() :]
                for m_drop_fk in re.finditer(
                    r"\bDROP\s+CONSTRAINT\s+(?:IF\s+EXISTS\s+)?([a-z0-9_]+_fkey)\b",
                    rest,
                    re.I,
                ):
                    cname = m_drop_fk.group(1).lower()
                    if "organization" in cname or "org_id" in cname:
                        refs["organizations"].pop(table, None)
                    elif "preset" in cname:
                        refs["environment_presets"].pop(table, None)
                    elif "environment" in cname:
                        refs["environments"].pop(table, None)
                for m_ref in REF_RE.finditer(rest):
                    target = m_ref.group(1).lower()
                    action = _norm_delete_action(m_ref.group(2))
                    refs[target].setdefault(table, set()).add(action)
    out: dict[str, set[str]] = {}
    for target in GUARDED_TARGETS:
        entries: set[str] = set()
        for table, actions in refs[target].items():
            for action in actions:
                entries.add(f"{table}:{action}")
        out[target] = entries
    return out


def parse_org_deletion_guard(test_text: str) -> dict[str, set[str]]:
    """Parse expected referencing_tables vec![...] lists from org_deletion_lifecycle.rs."""
    out: dict[str, set[str]] = {}
    for target in GUARDED_TARGETS:
        pat = re.compile(
            rf'referencing_tables\(&pool,\s*"{target}"\)\.await,\s*vec!\[(.*?)\]\s*\);',
            re.S,
        )
        m = pat.search(test_text)
        if not m:
            continue
        out[target] = set(re.findall(r'"([a-z0-9_]+:[a-z_]+)"', m.group(1)))
    return out


def validate_tree(root: Path) -> list[str]:
    failures: list[str] = []
    mig_dir = root / MIGRATIONS_DIR
    migrate_rs_path = root / MIGRATE_RS
    org_test_path = root / ORG_DELETION_TEST

    if not mig_dir.is_dir():
        return [f"migration-integrity: missing {MIGRATIONS_DIR}"]
    if not migrate_rs_path.is_file():
        return [f"migration-integrity: missing {MIGRATE_RS}"]

    files: list[tuple[int, str, bytes]] = []
    seen_versions: dict[int, str] = {}
    for path in sorted(mig_dir.iterdir()):
        if not path.name.endswith(".sql"):
            continue
        m = FILENAME_RE.match(path.name)
        if not m:
            failures.append(f"migration-integrity: malformed migration filename {path.name}")
            continue
        version = int(m.group(1))
        if version in seen_versions:
            failures.append(
                f"migration-integrity: duplicate migration version {version:04d}: "
                f"{seen_versions[version]} and {path.name}"
            )
            continue
        seen_versions[version] = path.name
        files.append((version, path.name, path.read_bytes()))

    files.sort(key=lambda item: item[0])
    expected_versions = list(range(1, len(files) + 1))
    actual_versions = [v for v, _, _ in files]
    if actual_versions != expected_versions:
        failures.append(
            f"migration-integrity: migration versions must be contiguous 1..{len(files)}, "
            f"got {actual_versions[-5:] if actual_versions else []}"
        )

    migrate_text = migrate_rs_path.read_text(encoding="utf-8")
    constants = dict(CONST_RE.findall(migrate_text))
    pinned_entries = [(int(v), name) for v, name in ENTRY_RE.findall(migrate_text)]
    pinned_map: dict[int, str] = {}
    for ver, const_name in pinned_entries:
        if ver in pinned_map:
            failures.append(f"migration-integrity: migrate.rs pins version {ver} more than once")
        if const_name not in constants:
            failures.append(f"migration-integrity: migrate.rs references undefined constant {const_name}")
            continue
        pinned_map[ver] = constants[const_name]

    for ver, name, raw in files:
        actual = hashlib.sha384(raw).hexdigest()
        expected = pinned_map.get(ver)
        if expected is None:
            failures.append(
                f"migration-integrity: {name} (version {ver}) is not pinned in {MIGRATE_RS} "
                f"(expected SHA-384 {actual})"
            )
        elif expected != actual:
            failures.append(
                f"migration-integrity: {name} SHA-384 mismatch in {MIGRATE_RS}: "
                f"pinned {expected[:16]}..., actual {actual[:16]}..."
            )
    extra_pins = sorted(set(pinned_map) - set(actual_versions))
    if extra_pins:
        failures.append(f"migration-integrity: {MIGRATE_RS} pins non-existent migrations: {extra_pins}")

    if org_test_path.is_file():
        guard_sets = parse_org_deletion_guard(org_test_path.read_text(encoding="utf-8"))
        sql_fks = extract_sql_fks(files)
        for target in GUARDED_TARGETS:
            if target not in guard_sets:
                failures.append(
                    f"migration-integrity: {ORG_DELETION_TEST} missing referencing_tables guard for {target}"
                )
                continue
            guard_tables = {entry.split(":", 1)[0] for entry in guard_sets[target]}
            sql_tables = {entry.split(":", 1)[0] for entry in sql_fks[target]}
            missing_tables = sorted(sql_tables - guard_tables)
            for table in missing_tables:
                sample_entries = sorted(e for e in sql_fks[target] if e.startswith(f"{table}:"))
                failures.append(
                    f"migration-integrity: migration FK {sample_entries[0]} referencing {target} is not "
                    f"registered in {ORG_DELETION_TEST} (schema_guard_enumerates_org_preset_and_environment_dependencies)"
                )
    return failures


def self_test() -> list[str]:
    import tempfile

    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="migration-integrity-") as td:
        root = Path(td)
        mig_dir = root / MIGRATIONS_DIR
        mig_dir.mkdir(parents=True)
        (root / MIGRATE_RS).parent.mkdir(parents=True, exist_ok=True)
        (root / ORG_DELETION_TEST).parent.mkdir(parents=True, exist_ok=True)

        sql1 = (
            "CREATE TABLE organizations (id TEXT PRIMARY KEY);\n"
            "CREATE TABLE environment_presets (id TEXT PRIMARY KEY, org_id TEXT REFERENCES organizations(id));\n"
            "CREATE TABLE environments (id TEXT PRIMARY KEY, preset_id TEXT REFERENCES environment_presets(id), "
            "org_id TEXT REFERENCES organizations(id));\n"
            "CREATE TABLE child_items (id TEXT PRIMARY KEY, org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE);\n"
        )
        (mig_dir / "0001_init.sql").write_text(sql1, encoding="utf-8")
        h1 = hashlib.sha384(sql1.encode("utf-8")).hexdigest()
        (root / MIGRATE_RS).write_text(
            f'const APPLIED_INIT_CHECKSUM: &str = "{h1}";\nlet pinned = [(1, APPLIED_INIT_CHECKSUM)];\n',
            encoding="utf-8",
        )
        (root / ORG_DELETION_TEST).write_text(
            'assert_eq!(referencing_tables(&pool, "organizations").await, vec!["child_items:cascade", "environment_presets:no_action", "environments:no_action"]);\n'
            'assert_eq!(referencing_tables(&pool, "environment_presets").await, vec!["environments:no_action"]);\n'
            'assert_eq!(referencing_tables(&pool, "environments").await, vec![]);\n',
            encoding="utf-8",
        )
        good = validate_tree(root)
        if good:
            failures.append(f"self-test: valid tree failed: {good}")

        # 1. Missing FK in org_deletion_lifecycle.rs fails.
        sql2 = "CREATE TABLE extra_org_ref (org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE);\n"
        (mig_dir / "0002_extra.sql").write_text(sql2, encoding="utf-8")
        h2 = hashlib.sha384(sql2.encode("utf-8")).hexdigest()
        (root / MIGRATE_RS).write_text(
            f'const APPLIED_INIT_CHECKSUM: &str = "{h1}";\n'
            f'const APPLIED_EXTRA_CHECKSUM: &str = "{h2}";\n'
            "let pinned = [(1, APPLIED_INIT_CHECKSUM), (2, APPLIED_EXTRA_CHECKSUM)];\n",
            encoding="utf-8",
        )
        fk_fail = validate_tree(root)
        if not any("extra_org_ref:cascade" in msg for msg in fk_fail):
            failures.append(f"self-test: unregistered FK was not caught: {fk_fail}")

        # 2. Wrong SHA-384 checksum fails.
        (root / MIGRATE_RS).write_text(
            f'const APPLIED_INIT_CHECKSUM: &str = "{h1}";\n'
            f'const APPLIED_EXTRA_CHECKSUM: &str = "{"0" * 96}";\n'
            "let pinned = [(1, APPLIED_INIT_CHECKSUM), (2, APPLIED_EXTRA_CHECKSUM)];\n",
            encoding="utf-8",
        )
        sha_fail = validate_tree(root)
        if not any("SHA-384 mismatch" in msg for msg in sha_fail):
            failures.append(f"self-test: SHA-384 mismatch was not caught: {sha_fail}")

        # 3. Duplicate version number fails.
        (mig_dir / "0002_collision.sql").write_text("SELECT 1;\n", encoding="utf-8")
        dup_fail = validate_tree(root)
        if not any("duplicate migration version 0002" in msg for msg in dup_fail):
            failures.append(f"self-test: duplicate migration version was not caught: {dup_fail}")
    return failures


def check_migration_integrity(args: argparse.Namespace) -> int:
    if args.self_test:
        failures = self_test()
        if failures:
            for item in failures:
                print(item)
            return 1
        print("migration-integrity: OK (self-test)")
        return 0
    failures = validate_tree(ROOT)
    if failures:
        for item in failures:
            print(item)
        return 1
    print("migration-integrity: OK")
    return 0
