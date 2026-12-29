"""Static PostgreSQL migration, locking-DDL, and org-deletion FK integrity check (#6990, #8178).

Catches migration numbering gaps/duplicates, mismatched migrate.rs SHA-384
checksums, blocking DDL (non-CONCURRENTLY CREATE INDEX and non-NOT VALID
ADD CONSTRAINT ... CHECK) on hot tables in new migrations (> 0138), and newly
introduced foreign keys referencing organizations, environment_presets, or
environments that are missing from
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

# Hot tables where blocking DDL (CREATE INDEX without CONCURRENTLY, or
# ALTER TABLE ADD [CONSTRAINT] CHECK without NOT VALID) can trigger a
# lock-queue stampede during rollout (#8178). Applied migrations <= 0138 are
# immutable and grandfathered; all new migrations (> 0138) must comply.
HOT_TABLES = frozenset(("environments", "warm_pool_slots", "audit_logs", "organizations"))
LOCKING_DDL_MIN_VERSION = 139

FILENAME_RE = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")
CONST_RE = re.compile(r'const\s+(APPLIED_[A-Z0-9_]+_CHECKSUM)\s*:\s*&str\s*=\s*"([0-9a-f]{96})"\s*;')
ENTRY_RE = re.compile(r"\(\s*(\d+)\s*,\s*(APPLIED_[A-Z0-9_]+_CHECKSUM)\s*\)")
EXPECTED_LEN_RE = re.compile(r"\bfirst\.len\(\)\s*==\s*(\d+)\b")
EXPECTED_RANGE_RE = re.compile(r"\.eq\(\s*1\.\.=(\d+)\s*\)")

# SQL statement parsers for static FK extraction and locking-DDL linting.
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
ALTER_TABLE_HOT_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?"
    r'(?:(?:"?public"?\.)?(?:(?P<table>[a-z_][a-z0-9_]*)|"(?P<qtable>[^"]+)"))'
    r'(?![a-z0-9_"])',
    re.I,
)
ADD_CHECK_RE = re.compile(
    r'\bADD\s+(?:CONSTRAINT\s+(?:[a-z_][a-z0-9_]*|"[^"]+")\s+)?CHECK\s*\(',
    re.I,
)
NOT_VALID_RE = re.compile(r"^\s*(?:NO\s+INHERIT\s+)?NOT\s+VALID\b", re.I)
CREATE_INDEX_RE = re.compile(
    r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?P<concurrently>CONCURRENTLY\s+)?"
    r"(?:IF\s+NOT\s+EXISTS\s+)?"
    r'(?:(?:[a-z_][a-z0-9_]*|"[^"]+")\s+)?'
    r"ON\s+(?:ONLY\s+)?"
    r'(?:(?:"?public"?\.)?(?:(?P<table>[a-z_][a-z0-9_]*)|"(?P<qtable>[^"]+)"))'
    r'(?![a-z0-9_"])',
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


def _strip_sql_comments_and_dollar_quotes(sql: str) -> str:
    clean = _strip_sql_comments(sql)
    # Remove dollar-quoted function bodies so SQL inside functions doesn't look like DDL.
    return re.sub(r"\$[a-zA-Z0-9_]*\$.*?\$[a-zA-Z0-9_]*\$", "''", clean, flags=re.S)


def check_locking_ddl(
    migration_files: list[tuple[int, str, bytes]],
    *,
    min_version: int = LOCKING_DDL_MIN_VERSION,
) -> list[str]:
    """Flag blocking DDL on hot tables in migrations with version >= min_version."""
    failures: list[str] = []
    for ver, name, raw in migration_files:
        if ver < min_version:
            continue
        clean = _strip_sql_comments_and_dollar_quotes(raw.decode("utf-8"))
        for stmt in clean.split(";"):
            stmt_s = stmt.strip()
            if not stmt_s:
                continue
            m_index = CREATE_INDEX_RE.search(stmt_s)
            if m_index:
                table = (m_index.group("table") or m_index.group("qtable") or "").lower()
                if table in HOT_TABLES and not m_index.group("concurrently"):
                    failures.append(
                        f"migration-integrity: {name}: CREATE INDEX on hot table {table} "
                        "must use CONCURRENTLY (with `-- no-transaction` if needed) to avoid "
                        "blocking writes during rollout"
                    )
                continue
            m_alter = ALTER_TABLE_HOT_RE.search(stmt_s)
            if m_alter:
                table = (m_alter.group("table") or m_alter.group("qtable") or "").lower()
                if table not in HOT_TABLES:
                    continue
                rest = stmt_s[m_alter.end() :]
                pos = 0
                while True:
                    m_check = ADD_CHECK_RE.search(rest, pos)
                    if not m_check:
                        break
                    _body, after_close = _extract_balanced_parens(rest, m_check.end() - 1)
                    tail = rest[after_close:]
                    if not NOT_VALID_RE.match(tail):
                        failures.append(
                            f"migration-integrity: {name}: ALTER TABLE {table} ADD CONSTRAINT ... CHECK "
                            "must use NOT VALID (followed by VALIDATE CONSTRAINT in a separate statement) "
                            "to avoid a full-table ACCESS EXCLUSIVE validation lock"
                        )
                    pos = after_close
    return failures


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
        clean = _strip_sql_comments_and_dollar_quotes(raw.decode("utf-8"))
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

    expected_count = len(files)
    len_matches = [int(v) for v in EXPECTED_LEN_RE.findall(migrate_text)]
    if not len_matches:
        failures.append(
            f"migration-integrity: {MIGRATE_RS} missing expected migration count assertion "
            f"(first.len() == {expected_count})"
        )
    else:
        for found in len_matches:
            if found != expected_count:
                failures.append(
                    f"migration-integrity: {MIGRATE_RS} expects first.len() == {found}, "
                    f"but {MIGRATIONS_DIR} has {expected_count} SQL migration file(s)"
                )

    range_matches = [int(v) for v in EXPECTED_RANGE_RE.findall(migrate_text)]
    if not range_matches:
        failures.append(
            f"migration-integrity: {MIGRATE_RS} missing expected migration range assertion "
            f"(.eq(1..={expected_count}))"
        )
    else:
        for found in range_matches:
            if found != expected_count:
                failures.append(
                    f"migration-integrity: {MIGRATE_RS} expects migration range 1..={found}, "
                    f"but {MIGRATIONS_DIR} has {expected_count} SQL migration file(s)"
                )

    failures.extend(check_locking_ddl(files))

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
            f'const APPLIED_INIT_CHECKSUM: &str = "{h1}";\n'
            "let pinned = [(1, APPLIED_INIT_CHECKSUM)];\n"
            "let _ = first.len() == 1 && first.iter().map(|m| m.0).eq(1..=1);\n",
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
            "let pinned = [(1, APPLIED_INIT_CHECKSUM), (2, APPLIED_EXTRA_CHECKSUM)];\n"
            "let _ = first.len() == 2 && first.iter().map(|m| m.0).eq(1..=2);\n",
            encoding="utf-8",
        )
        fk_fail = validate_tree(root)
        if not any("extra_org_ref:cascade" in msg for msg in fk_fail):
            failures.append(f"self-test: unregistered FK was not caught: {fk_fail}")

        # 1b. Stale expected migration count and range in migrate.rs fail.
        (root / MIGRATE_RS).write_text(
            f'const APPLIED_INIT_CHECKSUM: &str = "{h1}";\n'
            f'const APPLIED_EXTRA_CHECKSUM: &str = "{h2}";\n'
            "let pinned = [(1, APPLIED_INIT_CHECKSUM), (2, APPLIED_EXTRA_CHECKSUM)];\n"
            "let _ = first.len() == 1 && first.iter().map(|m| m.0).eq(1..=1);\n",
            encoding="utf-8",
        )
        count_fail = validate_tree(root)
        if not any("expects first.len() == 1" in msg for msg in count_fail):
            failures.append(f"self-test: stale first.len() count was not caught: {count_fail}")
        if not any("expects migration range 1..=1" in msg for msg in count_fail):
            failures.append(f"self-test: stale 1..=N range was not caught: {count_fail}")

        # 2. Wrong SHA-384 checksum fails.
        (root / MIGRATE_RS).write_text(
            f'const APPLIED_INIT_CHECKSUM: &str = "{h1}";\n'
            f'const APPLIED_EXTRA_CHECKSUM: &str = "{"0" * 96}";\n'
            "let pinned = [(1, APPLIED_INIT_CHECKSUM), (2, APPLIED_EXTRA_CHECKSUM)];\n"
            "let _ = first.len() == 2 && first.iter().map(|m| m.0).eq(1..=2);\n",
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

    # 4. Locking DDL lint on hot tables for new migrations (>= LOCKING_DDL_MIN_VERSION).
    grandfathered = [
        (
            LOCKING_DDL_MIN_VERSION - 1,
            "0138_grandfathered.sql",
            (
                "CREATE INDEX idx_env_old ON public.environments (org_id);\n"
                "ALTER TABLE public.environments ADD CONSTRAINT old_chk CHECK (org_id <> '');\n"
            ).encode("utf-8"),
        )
    ]
    gf_failures = check_locking_ddl(grandfathered)
    if gf_failures:
        failures.append(f"self-test: grandfathered migration should not be flagged: {gf_failures}")

    safe_new = [
        (
            LOCKING_DDL_MIN_VERSION,
            "0139_safe_ddl.sql",
            (
                "-- no-transaction\n"
                "-- CREATE INDEX idx_commented ON public.environments (org_id);\n"
                "/* ALTER TABLE public.organizations ADD CONSTRAINT c CHECK (true); */\n"
                "CREATE INDEX CONCURRENTLY idx_env_safe ON public.environments (org_id);\n"
                "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_wps_safe\n"
                "    ON ONLY public.warm_pool_slots (shape);\n"
                "CREATE INDEX idx_non_hot ON public.environments_archive (org_id);\n"
                "ALTER TABLE ONLY public.environments\n"
                "    DROP CONSTRAINT IF EXISTS env_state_check,\n"
                "    ADD CONSTRAINT env_state_check CHECK (state IN ('ready', 'stopped')) NOT VALID;\n"
                "ALTER TABLE public.environments VALIDATE CONSTRAINT env_state_check;\n"
                "ALTER TABLE public.organizations\n"
                "    ADD CONSTRAINT org_name_chk CHECK (char_length(name) > 0) NO INHERIT NOT VALID;\n"
                "CREATE FUNCTION public.fn_ignored() RETURNS void LANGUAGE plpgsql AS $$\n"
                "BEGIN\n"
                "    EXECUTE 'CREATE INDEX idx_in_fn ON public.audit_logs (id)';\n"
                "END;\n"
                "$$;\n"
            ).encode("utf-8"),
        )
    ]
    safe_failures = check_locking_ddl(safe_new)
    if safe_failures:
        failures.append(f"self-test: safe non-blocking DDL was falsely flagged: {safe_failures}")

    for table in sorted(HOT_TABLES):
        blocking_idx = [
            (
                LOCKING_DDL_MIN_VERSION,
                f"0139_blocking_idx_{table}.sql",
                f"CREATE INDEX IF NOT EXISTS idx_{table}_bad ON public.{table} (id);\n".encode("utf-8"),
            )
        ]
        idx_failures = check_locking_ddl(blocking_idx)
        if not any("CONCURRENTLY" in msg and table in msg for msg in idx_failures):
            failures.append(
                f"self-test: non-CONCURRENTLY CREATE INDEX on {table} was not caught: {idx_failures}"
            )

        blocking_check = [
            (
                LOCKING_DDL_MIN_VERSION,
                f"0139_blocking_check_{table}.sql",
                (
                    f"ALTER TABLE ONLY public.{table}\n"
                    f"    DROP CONSTRAINT IF EXISTS {table}_old_chk,\n"
                    f"    ADD CONSTRAINT {table}_new_chk CHECK (id IS NOT NULL AND (id <> ''));\n"
                ).encode("utf-8"),
            )
        ]
        chk_failures = check_locking_ddl(blocking_check)
        if not any("NOT VALID" in msg and table in msg for msg in chk_failures):
            failures.append(
                f"self-test: non-NOT VALID ADD CONSTRAINT CHECK on {table} was not caught: {chk_failures}"
            )

    unnamed_check = [
        (
            LOCKING_DDL_MIN_VERSION,
            "0139_unnamed_check.sql",
            b'ALTER TABLE "organizations" ADD CHECK (id <> \'\');\n',
        )
    ]
    unnamed_failures = check_locking_ddl(unnamed_check)
    if not any("NOT VALID" in msg and "organizations" in msg for msg in unnamed_failures):
        failures.append(
            f"self-test: unnamed ADD CHECK without NOT VALID was not caught: {unnamed_failures}"
        )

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
