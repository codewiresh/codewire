#!/usr/bin/env python3
"""Every database test runs in exactly one database suite.

A database test is a Rust test whose #[ignore] reason names DATABASE_URL, such
as `#[ignore = "requires isolated TEST_DATABASE_URL"]`; a test written by a
macro (`macro_rules! NAME { ($name:ident, ...) => { #[ignore = ...] fn $name`)
is named by the first argument of each `NAME!(` call in the same file.

Before it runs a suite, run-integration-verification.sh lists the tests that
suite's own filter selects into one file of `PACKAGE<TAB>TEST` lines, and the
suite must then pass exactly that many. This check reads those listings and
the sources, and fails when a database test is in no listing (no lane runs
it) or in more than one (two lanes run it). So no count is kept anywhere: a
lane's filter that drops a test, a new test no lane selects, and a suite that
disappears all fail here.

A pull request's tests are compiled from its head merged onto main (#5146),
but its lanes are the head's own. With --compiled-root MERGED, ROOT is the
head and only the database tests both trees define are checked, counted as
MERGED defines them. A test main renamed or removed since the head's base is
in no compiled binary, and one main added may be in no head lane; main's own
run checks both. The pull request's own tests are in both trees, so a test
it adds or renames is still checked. The tests left out are reported by name,
and a MERGED that is missing or holds no database test fails rather than
narrowing nothing.

Usage:
  database-test-coverage.py --root ROOT [--compiled-root MERGED] --listings DIR
  database-test-coverage.py --root ROOT --static [--integration-script FILE]
  database-test-coverage.py --self-test
"""

import argparse
from collections import defaultdict
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile
import tomllib

IGNORE = re.compile(r'#\[ignore\s*=\s*"[^"]*DATABASE_URL[^"]*"\s*\]')
IGNORE_BYTES = re.compile(rb'#\[ignore\s*=\s*"[^"]*DATABASE_URL[^"]*"\s*\]')
FUNCTION = re.compile(r'\bfn\s+(\$?[A-Za-z_][A-Za-z0-9_]*)')
MACRO = re.compile(r'\bmacro_rules!\s*([A-Za-z_][A-Za-z0-9_]*)')
# How many skipped tests the report names before it only counts them.
SHOWN = 20
METAVARIABLE = re.compile(r'\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([a-z]+)')
PATH_ATTR = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')
CFG_FEATURE = re.compile(r'feature\s*=\s*"([^"]+)"')
COMMENT_OR_STR = re.compile(
    r'//[^\n]*'
    r'|/\*(?:[^*]|\*(?!/))*\*/'
    r'|(?<![A-Za-z0-9_])b?r(#*)"[\s\S]*?"\1'
    r'|b?"(?:\\[\s\S]|[^"\\])*"'
    r"|b?'(?:\\[\s\S][^']*|[^'\\])'"
)
RUST_TOKEN = re.compile(
    r'(#\[[^\]]*\])'
    r'|(\binclude!\s*\(\s*"[^"]*"\s*\))'
    r'|\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*([;{])'
    r'|([{}])'
    r'|\bfn\s+(\$?[A-Za-z_][A-Za-z0-9_]*)'
)
RUST_NO_INLINE_MOD = re.compile(
    r'(#\[[^\]]*\])'
    r'|(\binclude!\s*\(\s*"[^"]*"\s*\))'
    r'|\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*(;)'
    r'|\bfn\s+(\$?[A-Za-z_][A-Za-z0-9_]*)'
    r'|(\b(?:struct|enum|impl|trait|const|static|type|use|macro_rules)\b)'
)
EXTERNAL_MOD = re.compile(r'\bmod\s+[A-Za-z_][A-Za-z0-9_]*\s*;')
INLINE_MOD = re.compile(r'\bmod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{')


def package_of(path, root):
    """The Cargo package a source file belongs to: its nearest manifest's."""
    for directory in path.parents:
        manifest = directory / 'Cargo.toml'
        if manifest.is_file():
            data = tomllib.loads(manifest.read_text())
            if 'package' in data:
                return data['package']['name']
        if directory == root:
            break
    raise ValueError(f'{path}: no Cargo package owns this file')


def macro_tests(text, attribute, variable, where):
    """The tests a macro_rules body writes, one per call in the same file."""
    definitions = [match for match in MACRO.finditer(text) if match.start() < attribute]
    if not definitions:
        raise ValueError(f'{where}: fn ${variable} outside a macro_rules')
    definition = definitions[-1]
    matcher = METAVARIABLE.search(text, definition.end())
    if not matcher or matcher.group(1) != variable or matcher.group(2) != 'ident':
        raise ValueError(f'{where}: macro {definition.group(1)} must take the test name '
                         f'as its first argument, ${variable}:ident')
    call = re.compile(r'(?<![A-Za-z0-9_])' + re.escape(definition.group(1))
                      + r'!\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)')
    names = [match.group(1) for match in call.finditer(text)]
    if not names:
        raise ValueError(f'{where}: macro {definition.group(1)} writes database tests '
                         'but this file never calls it')
    return names


def database_tests(root):
    """(package, function name) for every database test under ROOT/crates."""
    tests = []
    for path in sorted((root / 'crates').rglob('*.rs')):
        if 'target' in path.relative_to(root).parts:
            continue
        text = path.read_text()
        for attribute in IGNORE.finditer(text):
            where = f'{path.relative_to(root)}:{text.count(chr(10), 0, attribute.start()) + 1}'
            function = FUNCTION.search(text, attribute.end())
            if not function:
                raise ValueError(f'{where}: no test function follows this #[ignore]')
            name = function.group(1)
            names = (macro_tests(text, attribute.start(), name[1:], where)
                     if name.startswith('$') else [name])
            package = package_of(path, root)
            tests.extend((package, test, where) for test in names)
    return tests


def read_listings(directory):
    """{(package, test): [suite, ...]} from the lanes' listings."""
    suites = defaultdict(list)
    files = sorted(Path(directory).glob('*.list'))
    if not files:
        raise ValueError(f'{directory}: no suite listings; no database suite ran')
    for listing in files:
        for line in listing.read_text().splitlines():
            package, separator, test = line.partition('\t')
            if not separator or not package or not test:
                raise ValueError(f'{listing}: malformed listing line {line!r}')
            suites[(package, test)].append(listing.stem)
    return suites


def check(root, directory, compiled_root=None):
    """The errors: database tests that no suite or several suites run."""
    listed = read_listings(directory)
    by_name = defaultdict(list)
    for (package, test), suites in listed.items():
        by_name[(package, test.rsplit('::', 1)[-1])].append((test, suites))
    tests = database_tests(root)
    skipped = {}
    if compiled_root is not None:
        if not compiled_root.is_dir():
            raise ValueError(f'{compiled_root}: the merged source is not a folder')
        compiled = database_tests(compiled_root)
        if not compiled:
            raise ValueError(f'{compiled_root}: the merged source defines no database test')
        in_root = {(package, name) for package, name, _ in tests}
        in_compiled = {(package, name) for package, name, _ in compiled}
        skipped = {'renamed or removed on main': sorted(in_root - in_compiled),
                   'added on main': sorted(in_compiled - in_root)}
        tests = [test for test in compiled if test[:2] in in_root]
    wanted = defaultdict(list)
    for package, name, where in tests:
        wanted[(package, name)].append(where)
    errors = []
    for (package, name), places in sorted(wanted.items()):
        found = by_name.get((package, name), [])
        if len(found) < len(places):
            errors.append(f'{package} database test {name} ({", ".join(places)}) runs in no '
                          'database lane: give a lane a filter that selects it')
            continue
        if len(found) > len(places):
            errors.append(f'{package} has more tests named {name} than database tests of that '
                          f'name ({", ".join(test for test, _ in found)}); rename one')
            continue
        for test, suites in found:
            if len(suites) > 1:
                errors.append(f'{package} database test {test} runs in {len(suites)} suites '
                              f'({", ".join(sorted(suites))}); it must run in one')
    total = sum(map(len, wanted.values()))
    return errors, total, len({suite for suites in listed.values() for suite in suites}), skipped


def _blank_comment_or_string(match):
    text = match.group(0)
    if text[0] == '/':
        return ' ' * len(text)
    return text[0] + ' ' * (len(text) - 2) + text[-1]


def strip_comments_and_strings(text):
    """Blank comments and string interiors while preserving byte offsets."""
    return COMMENT_OR_STR.sub(_blank_comment_or_string, text)


def parse_database_suites(integration_script):
    """Parse counted_suite filters from active database_lane_* functions."""
    if not integration_script.is_file():
        raise ValueError(f'{integration_script}: integration verification script not found')
    raw = integration_script.read_text()
    joined = re.sub(r'\\\n\s*', ' ', raw)

    active_lanes = None
    lanes_match = re.search(r'\bDATABASE_LANES=\((.*?)^\s*\)', raw, re.M | re.S)
    if lanes_match:
        active_lanes = set()
        for line in lanes_match.group(1).splitlines():
            lane = line.split('#', 1)[0].strip().strip('"\'')
            if lane:
                active_lanes.add('database_lane_' + lane.replace('-', '_'))

    suites = []
    for match in re.finditer(r'^(database_lane_[a-z0-9_]+)\(\)\s*\{(.*?)^\}', joined, re.M | re.S):
        lane, body = match.group(1), match.group(2)
        if active_lanes is not None and lane not in active_lanes:
            continue
        for line in body.splitlines():
            stripped = line.strip()
            if not stripped.startswith('counted_suite '):
                continue
            tokens = shlex.split(stripped)
            if len(tokens) < 4 or '--' not in tokens:
                raise ValueError(f'{integration_script}: malformed counted_suite in {lane}: {stripped}')
            suite_name = tokens[2]
            cmd = tokens[tokens.index('--') + 1:]
            if len(cmd) < 2 or cmd[0] != 'cargo' or cmd[1] != 'test':
                raise ValueError(f'{integration_script}: counted_suite {suite_name} does not run cargo test')
            pkg = target_kind = target_name = test_filter = None
            exact = False
            ignored_mode = 'default'
            no_default = False
            features = set()
            skips = []
            idx = 2
            in_test_args = False
            while idx < len(cmd):
                arg = cmd[idx]
                if not in_test_args:
                    if arg == '--':
                        in_test_args = True
                    elif arg in ('-p', '--package'):
                        pkg = cmd[idx + 1]
                        idx += 1
                    elif arg == '--lib':
                        target_kind = 'lib'
                    elif arg == '--test':
                        target_kind = 'test'
                        target_name = cmd[idx + 1]
                        idx += 1
                    elif arg == '--bin':
                        target_kind = 'bin'
                        target_name = cmd[idx + 1]
                        idx += 1
                    elif arg == '--no-default-features':
                        no_default = True
                    elif arg == '--features':
                        features.update(f.strip() for f in cmd[idx + 1].split(',') if f.strip())
                        idx += 1
                    elif arg == '--profile':
                        idx += 1
                    elif arg.startswith('-'):
                        pass
                    else:
                        test_filter = arg
                else:
                    if arg == '--ignored':
                        ignored_mode = 'only'
                    elif arg == '--include-ignored':
                        ignored_mode = 'all'
                    elif arg == '--exact':
                        exact = True
                    elif arg == '--skip':
                        skips.append(cmd[idx + 1])
                        idx += 1
                    elif arg.startswith('--skip='):
                        skips.append(arg.split('=', 1)[1])
                idx += 1
            suites.append({
                'lane': lane,
                'name': suite_name,
                'pkg': pkg,
                'target_kind': target_kind,
                'target_name': target_name,
                'filter': test_filter,
                'exact': exact,
                'ignored': ignored_mode,
                'skips': skips,
                'no_default': no_default,
                'features': features,
            })
    if not suites:
        raise ValueError(f'{integration_script}: no counted_suite definitions found in database lanes')
    return suites


def _matches_static_suite(suite, pkg, target_kind, target_name, full_test_path, req_features, default_features):
    if suite['pkg'] != pkg:
        return False
    if suite['target_kind'] != target_kind:
        return False
    if target_kind in ('test', 'bin') and suite['target_name'] != target_name:
        return False
    if suite['ignored'] not in ('only', 'all'):
        return False
    if req_features:
        active = set(suite['features'])
        if not suite['no_default']:
            active |= default_features.get(pkg, set())
        if not req_features.issubset(active):
            return False
    flt = suite['filter']
    if flt is not None:
        if suite['exact']:
            if full_test_path != flt:
                return False
        elif flt not in full_test_path:
            return False
    for skip in suite['skips']:
        if suite['exact']:
            if full_test_path == skip:
                return False
        elif skip in full_test_path:
            return False
    return True


def static_database_tests(root):
    """Walk crate module trees to resolve full test paths and required features."""
    crates_root = root / 'crates'
    if not crates_root.is_dir():
        return [], {}, set()

    db_test_files = set()
    crates_with_db = set()
    for dirpath, dirnames, filenames in os.walk(crates_root):
        dirnames[:] = [d for d in dirnames if d != 'target']
        for filename in filenames:
            if not filename.endswith('.rs'):
                continue
            path = Path(dirpath) / filename
            data = path.read_bytes()
            if b'DATABASE_URL' in data and IGNORE_BYTES.search(data):
                db_test_files.add(path.resolve())
                for directory in path.parents:
                    if (directory / 'Cargo.toml').is_file():
                        crates_with_db.add(directory)
                        break
                    if directory == root:
                        break

    if not db_test_files:
        return [], {}, set()

    default_features = {}
    visited = set()
    reached_db_files = set()
    results = []

    def walk_file(file_path, pkg, target_kind, target_name, mod_path, search_dir, req_features):
        if not file_path.is_file():
            return
        real = file_path.resolve()
        key = (real, tuple(mod_path), tuple(sorted(req_features)))
        if key in visited:
            return
        visited.add(key)
        is_db_file = real in db_test_files
        if is_db_file:
            reached_db_files.add(real)
        text = file_path.read_text()
        if not is_db_file and not EXTERNAL_MOD.search(text) and 'include!' not in text:
            return

        cleaned = strip_comments_and_strings(text)
        brace_depth = 0
        mod_stack = []
        pending_attrs = []
        has_inline_mod = bool(INLINE_MOD.search(cleaned))
        scanner = RUST_TOKEN if has_inline_mod else RUST_NO_INLINE_MOD

        for match in scanner.finditer(cleaned):
            kind = match.lastindex
            if kind == 1:
                pending_attrs.append((match.start(), text[match.start():match.end()]))
            elif kind == 2:
                raw_inc = text[match.start():match.end()]
                inc_match = re.search(r'"([^"]+)"', raw_inc)
                if inc_match:
                    inc_path = file_path.parent / inc_match.group(1)
                    cur_mods = mod_path + [name for _, name, _ in mod_stack]
                    cur_feats = set(req_features)
                    for _, _, fset in mod_stack:
                        cur_feats |= fset
                    walk_file(inc_path, pkg, target_kind, target_name, cur_mods, inc_path.parent, cur_feats)
                pending_attrs.clear()
            elif kind == 4:
                mod_name = match.group(3)
                delim = match.group(4)
                path_override = None
                added_feats = set()
                for _, attr in pending_attrs:
                    path_match = PATH_ATTR.search(attr)
                    if path_match:
                        path_override = path_match.group(1)
                    if attr.startswith('#[cfg(') and 'not(' not in attr and 'any(' not in attr:
                        for feat_match in CFG_FEATURE.finditer(attr):
                            added_feats.add(feat_match.group(1))
                pending_attrs.clear()
                cur_mods = mod_path + [name for _, name, _ in mod_stack]
                cur_feats = set(req_features)
                for _, _, fset in mod_stack:
                    cur_feats |= fset
                cur_feats |= added_feats
                if delim == '{':
                    brace_depth += 1
                    mod_stack.append((brace_depth, mod_name, added_feats))
                else:
                    cur_search = search_dir
                    for _, inline_name, _ in mod_stack:
                        cur_search = cur_search / inline_name
                    if path_override:
                        candidate = cur_search / path_override
                        if not candidate.is_file():
                            candidate = file_path.parent / path_override
                        child_file = candidate
                        child_search = child_file.parent
                    else:
                        cand_file = cur_search / f'{mod_name}.rs'
                        cand_mod = cur_search / mod_name / 'mod.rs'
                        if cand_file.is_file():
                            child_file = cand_file
                            child_search = cur_search / mod_name
                        elif cand_mod.is_file():
                            child_file = cand_mod
                            child_search = cur_search / mod_name
                        else:
                            continue
                    walk_file(child_file, pkg, target_kind, target_name,
                              cur_mods + [mod_name], child_search, cur_feats)
            elif has_inline_mod and kind == 5:
                if match.group(5) == '{':
                    brace_depth += 1
                else:
                    if mod_stack and mod_stack[-1][0] == brace_depth:
                        mod_stack.pop()
                    brace_depth = max(0, brace_depth - 1)
                pending_attrs.clear()
            elif (has_inline_mod and kind == 6) or (not has_inline_mod and kind == 5):
                if is_db_file:
                    fn_name = match.group(kind)
                    db_attr = None
                    added_feats = set()
                    for pos, attr in pending_attrs:
                        if IGNORE.fullmatch(attr.strip()):
                            db_attr = pos
                        if attr.startswith('#[cfg(') and 'not(' not in attr and 'any(' not in attr:
                            for feat_match in CFG_FEATURE.finditer(attr):
                                added_feats.add(feat_match.group(1))
                    if db_attr is not None:
                        where = f'{file_path.relative_to(root)}:{text.count(chr(10), 0, db_attr) + 1}'
                        cur_mods = mod_path + [name for _, name, _ in mod_stack]
                        cur_feats = set(req_features)
                        for _, _, fset in mod_stack:
                            cur_feats |= fset
                        cur_feats |= added_feats
                        if fn_name.startswith('$'):
                            names = macro_tests(text, db_attr, fn_name[1:], where)
                            for name in names:
                                results.append((pkg, target_kind, target_name,
                                                '::'.join(cur_mods + [name]), cur_feats, where))
                        else:
                            results.append((pkg, target_kind, target_name,
                                            '::'.join(cur_mods + [fn_name]), cur_feats, where))
                pending_attrs.clear()
            else:
                pending_attrs.clear()

    for crate_dir in sorted(crates_with_db):
        data = tomllib.loads((crate_dir / 'Cargo.toml').read_text())
        if 'package' not in data:
            continue
        pkg = data['package']['name']
        default_features[pkg] = set(data.get('features', {}).get('default', []))
        lib_rs = crate_dir / 'src' / 'lib.rs'
        if lib_rs.is_file():
            walk_file(lib_rs, pkg, 'lib', None, [], crate_dir / 'src', set())
        main_rs = crate_dir / 'src' / 'main.rs'
        if main_rs.is_file():
            walk_file(main_rs, pkg, 'bin', pkg, [], crate_dir / 'src', set())
        bin_dir = crate_dir / 'src' / 'bin'
        if bin_dir.is_dir():
            for entry in sorted(bin_dir.iterdir()):
                if entry.is_file() and entry.suffix == '.rs':
                    walk_file(entry, pkg, 'bin', entry.stem, [], bin_dir / entry.stem, set())
                elif entry.is_dir() and (entry / 'main.rs').is_file():
                    walk_file(entry / 'main.rs', pkg, 'bin', entry.name, [], entry, set())
        tests_dir = crate_dir / 'tests'
        if tests_dir.is_dir():
            for entry in sorted(tests_dir.iterdir()):
                if entry.is_file() and entry.suffix == '.rs':
                    walk_file(entry, pkg, 'test', entry.stem, [], tests_dir / entry.stem, set())
                elif entry.is_dir() and (entry / 'main.rs').is_file():
                    walk_file(entry / 'main.rs', pkg, 'test', entry.name, [], entry, set())

    unreached = db_test_files - reached_db_files
    return results, default_features, unreached


def check_static(root, integration_script):
    """Static check: every database test matches exactly one database lane filter."""
    suites = parse_database_suites(integration_script)
    tests, default_features, unreached = static_database_tests(root)
    errors = []
    for path in sorted(unreached):
        rel = path.relative_to(root)
        pkg = package_of(path, root)
        errors.append(
            f'{pkg} database test file {rel} is not reachable from any crate module tree '
            'and runs in no database lane'
        )
    for pkg, target_kind, target_name, full_path, req_features, where in sorted(tests):
        hits = [
            suite['name'] for suite in suites
            if _matches_static_suite(
                suite, pkg, target_kind, target_name, full_path, req_features, default_features
            )
        ]
        if not hits:
            errors.append(
                f'{pkg} database test {full_path} ({where}) runs in no database lane: '
                'give a lane in scripts/ci/verify/run-integration-verification.sh a filter that selects it'
            )
        elif len(hits) > 1:
            errors.append(
                f'{pkg} database test {full_path} ({where}) runs in {len(hits)} suites '
                f'({", ".join(sorted(hits))}); it must run in one'
            )
    return errors, len(tests), len(suites)


def self_test():
    """Old fail, new pass: an unwired test, a test two suites run, a macro."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        crate = root / 'crates' / 'demo'
        (crate / 'src').mkdir(parents=True)
        (crate / 'Cargo.toml').write_text('[package]\nname = "codewire-demo"\nversion = "0.0.0"\n')
        (crate / 'src' / 'lib.rs').write_text('''
#[cfg(test)]
mod tests {
    #[tokio::test]
    #[ignore = "requires isolated TEST_DATABASE_URL"]
    async fn db_one() {}
    #[test]
    #[ignore = "requires the selected service harness"]
    fn not_a_database_test() {}
    macro_rules! case { ($name:ident, $body:block) => {
        #[test]
        #[ignore="requires DATABASE_URL"]
        fn $name() $body
    };}
    case!(db_two, {});
    case!(
        db_three,
        {}
    );
}
''')
        listings = root / 'listings'
        listings.mkdir()

        def write(**suites):
            for old in listings.iterdir():
                old.unlink()
            for suite, tests in suites.items():
                (listings / f'{suite}.list').write_text(
                    ''.join(f'codewire-demo\t{test}\n' for test in tests))
            return check(root, listings)

        assert [name for _, name, _ in database_tests(root)] == ['db_one', 'db_two', 'db_three']
        errors, total, suites, _ = write(a=['tests::db_one', 'tests::db_two'], b=['tests::db_three'])
        assert errors == [] and total == 3 and suites == 2, errors
        # A lane whose filter drops a test (or a suite that disappears).
        errors, _, _, _ = write(a=['tests::db_one', 'tests::db_two'])
        assert len(errors) == 1 and 'db_three' in errors[0] and 'no database lane' in errors[0], errors
        # A new test no lane selects.
        errors, _, _, _ = write(a=['tests::db_two'], b=['tests::db_three'])
        assert len(errors) == 1 and 'db_one' in errors[0], errors
        # Two lanes running one test.
        errors, _, _, _ = write(a=['tests::db_one', 'tests::db_two'], b=['tests::db_three', 'tests::db_two'])
        assert len(errors) == 1 and 'runs in 2 suites (a, b)' in errors[0], errors
        # Listing a test that is not a database test is harmless.
        errors, _, _, _ = write(a=['tests::db_one', 'tests::db_two', 'tests::db_three', 'tests::other'])
        assert errors == [], errors
        # No listing at all is no proof.
        try:
            write()
        except ValueError as error:
            assert 'no suite listings' in str(error)
        else:
            raise AssertionError('an empty listing folder passed')
        # A pull request built merged onto main: main renamed db_one to
        # db_renamed and added db_main, which the head's lanes don't run.
        merged = root / 'merged'
        (merged / 'crates' / 'demo' / 'src').mkdir(parents=True)
        (merged / 'crates' / 'demo' / 'Cargo.toml').write_text((crate / 'Cargo.toml').read_text())
        (merged / 'crates' / 'demo' / 'src' / 'lib.rs').write_text(
            (crate / 'src' / 'lib.rs').read_text().replace('fn db_one()', 'fn db_renamed()')
            + '#[ignore = "requires TEST_DATABASE_URL"]\nfn db_main() {}\n')
        compiled = ['tests::db_renamed', 'tests::db_two', 'tests::db_three']
        write(a=compiled)
        # Scanning the head alone wants db_one, which no compiled binary has.
        errors, _, _, _ = check(root, listings)
        assert len(errors) == 1 and 'db_one' in errors[0], errors
        # Scanning the merged tree alone wants main's db_renamed and db_main.
        write(a=['tests::db_two', 'tests::db_three'])
        errors, _, _, _ = check(merged, listings)
        assert len(errors) == 2 and 'db_main' in errors[0] and 'db_renamed' in errors[1], errors
        # Both trees: only db_two and db_three are wanted, and they run.
        errors, total, _, skipped = check(root, listings, merged)
        assert errors == [] and total == 2, errors
        assert skipped == {'renamed or removed on main': [('codewire-demo', 'db_one')],
                           'added on main': [('codewire-demo', 'db_main'), ('codewire-demo', 'db_renamed')]}, skipped
        # The head's own test still counts: a lane that drops db_three fails.
        write(a=['tests::db_two'])
        errors, _, _, _ = check(root, listings, merged)
        assert len(errors) == 1 and 'db_three' in errors[0], errors
        # The pull request renames its own db_two to db_pr, in both trees, and
        # its lanes still list the old name: db_pr is wanted and runs nowhere.
        for tree in (crate, merged / 'crates' / 'demo'):
            source = tree / 'src' / 'lib.rs'
            source.write_text(source.read_text().replace('case!(db_two,', 'case!(db_pr,'))
        write(a=['tests::db_two', 'tests::db_three'])
        errors, _, _, _ = check(root, listings, merged)
        assert len(errors) == 1 and 'db_pr' in errors[0] and 'no database lane' in errors[0], errors
        # A merged source that is missing, or holds no database test, fails
        # closed instead of checking nothing.
        empty = root / 'merged-empty'
        (empty / 'crates').mkdir(parents=True)
        for bad, words in ((root / 'merged-missing', 'not a folder'), (empty, 'no database test')):
            try:
                check(root, listings, bad)
            except ValueError as error:
                assert words in str(error), error
            else:
                raise AssertionError(f'{bad.name} passed')
        # A macro that takes its name elsewhere cannot be read: fail closed.
        (crate / 'src' / 'lib.rs').write_text('''
macro_rules! case { ($body:block, $name:ident) => {
    #[ignore = "requires TEST_DATABASE_URL"]
    fn $name() $body
};}
case!({}, db_four);
''')
        try:
            database_tests(root)
        except ValueError as error:
            assert 'first argument' in str(error), error
        else:
            raise AssertionError('an unreadable test macro passed')

        # Static mode: matches Rust module trees against counted_suite filters
        # without compiling or starting Postgres.
        static_root = root / 'static-fixture'
        scrate = static_root / 'crates' / 'demo'
        (scrate / 'src' / 'api').mkdir(parents=True)
        (scrate / 'Cargo.toml').write_text(
            '[package]\nname = "codewire-demo"\nversion = "0.0.0"\n'
            '[features]\nssh = []\n'
        )
        (scrate / 'src' / 'lib.rs').write_text('mod api;\n')
        (scrate / 'src' / 'api.rs').write_text(
            '#[path = "wired_database_tests.rs"]\nmod wired;\n'
            '#[cfg(feature = "ssh")]\nmod ssh_tests {\n'
            '    #[tokio::test]\n'
            '    #[ignore = "requires isolated TEST_DATABASE_URL"]\n'
            '    async fn db_ssh() {}\n'
            '}\n'
        )
        (scrate / 'src' / 'api' / 'wired_database_tests.rs').write_text(
            '#[tokio::test]\n'
            '#[ignore = "requires isolated TEST_DATABASE_URL"]\n'
            'async fn db_wired() {}\n'
        )
        script = static_root / 'run-integration-verification.sh'
        script.write_text('''
readonly DATABASE_LANES=(
  demo
)
database_lane_demo() {
  counted_suite "wired suite" demo-wired \\
    TEST_DATABASE_URL="$DATABASE_URL_RUST" -- \\
    cargo test --locked -p codewire-demo --lib 'api::wired::' \\
      -- --ignored --nocapture --test-threads=1

  counted_suite "ssh suite" demo-ssh \\
    TEST_DATABASE_URL="$DATABASE_URL_RUST" -- \\
    cargo test --locked -p codewire-demo --features ssh --lib 'api::ssh_tests::' \\
      -- --ignored --nocapture --test-threads=1
}
''')
        errors, total, suite_count = check_static(static_root, script)
        assert errors == [] and total == 2 and suite_count == 2, (errors, total, suite_count)
        # Adding an unwired database test module fails immediately.
        (scrate / 'src' / 'api.rs').write_text(
            (scrate / 'src' / 'api.rs').read_text() + 'mod unwired_database_tests;\n'
        )
        (scrate / 'src' / 'api' / 'unwired_database_tests.rs').write_text(
            '#[tokio::test]\n'
            '#[ignore = "requires isolated TEST_DATABASE_URL"]\n'
            'async fn db_orphan() {}\n'
        )
        errors, _, _ = check_static(static_root, script)
        assert len(errors) == 1 and 'api::unwired_database_tests::db_orphan' in errors[0] \
            and 'runs in no database lane' in errors[0], errors
    print('database-test-coverage self-test: OK')


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--root', type=Path)
    parser.add_argument('--compiled-root', type=Path)
    parser.add_argument('--listings', type=Path)
    parser.add_argument('--static', action='store_true', dest='static_mode')
    parser.add_argument('--integration-script', type=Path)
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.static_mode:
        if not args.root:
            parser.error('--root is required with --static')
        if args.listings or args.compiled_root:
            parser.error('--static cannot be combined with --listings or --compiled-root')
        root = args.root.resolve()
        integration_script = (
            args.integration_script.resolve()
            if args.integration_script
            else root / 'scripts/ci/verify/run-integration-verification.sh'
        )
        try:
            errors, total, suites = check_static(root, integration_script)
        except (ValueError, OSError) as error:
            print(f'::error::{error}', file=sys.stderr)
            return 1
        for error in errors:
            print(f'::error::{error}', file=sys.stderr)
        if errors:
            return 1
        print(f'[database-test-coverage] static check: each of {total} database tests '
              f'matches exactly one of {suites} database suites')
        return 0
    if not args.root or not args.listings:
        parser.error('--root and --listings (or --static) are required')
    try:
        errors, total, suites, skipped = check(
            args.root.resolve(), args.listings,
            args.compiled_root.resolve() if args.compiled_root else None)
    except (ValueError, OSError) as error:
        print(f'::error::{error}', file=sys.stderr)
        return 1
    for error in errors:
        print(f'::error::{error}', file=sys.stderr)
    if errors:
        return 1
    for why, tests in skipped.items():
        if tests:
            shown = ', '.join(f'{package}::{name}' for package, name in tests[:SHOWN])
            more = f' and {len(tests) - SHOWN} more' if len(tests) > SHOWN else ''
            print(f'[database-test-coverage] not checked here, {len(tests)} defined by one tree '
                  f'only ({why}; main\'s run checks them): {shown}{more}')
    print(f'[database-test-coverage] each of {total} database tests runs in exactly one '
          f'of {suites} database suites')
    return 0


if __name__ == '__main__':
    sys.exit(main())
