#!/usr/bin/env bash
# Synthetic commands exercise the real cross-check wrapper, never a real build.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
python3 - "$ROOT" <<'PY'
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

source = Path(sys.argv[1])
check = source / 'scripts/ci/verify/check-darwin-cross.sh'
# Clippy with warnings as errors: Linux clippy never compiles macOS-only code.
expected_check = ['clippy', '--locked', '-p', 'codewire-local-vmm',
                  '-p', 'codewire-vmm-guest-probe', '-p', 'codewire-confinement', '-p', 'codewire-egress-worker', '--target', 'aarch64-apple-darwin',
                  '--', '-D', 'warnings']
# The macOS cw links Apple frameworks, so Linux only compile-checks it, after
# the CLI library's macOS-only unit tests.
expected_cli_tests = ['clippy', '--locked', '-p', 'codewire-cli', '--lib', '--tests',
                      '--target', 'aarch64-apple-darwin', '--', '-D', 'warnings']
# The macOS test code of the local VMM and of cw's integration tests, which
# nothing else compiles (#3810).
expected_vmm_tests = ['clippy', '--locked', '-p', 'codewire-local-vmm', '-p', 'codewire-confinement', '-p', 'codewire-egress-worker',
                      '--lib', '--tests',
                      '--target', 'aarch64-apple-darwin', '--', '-D', 'warnings']
expected_bin_tests = ['clippy', '--locked', '-p', 'codewire-cli-bin', '--tests',
                      '--target', 'aarch64-apple-darwin', '--', '-D', 'warnings']
expected_cli = ['clippy', '--locked', '-p', 'codewire-cli-bin', '--bin', 'cw',
                '--target', 'aarch64-apple-darwin', '--', '-D', 'warnings']
# Without a shared jobserver, one cw check for both targets, after the others.
expected_cli_both = ['clippy', '--locked', '-p', 'codewire-cli-bin', '--bin', 'cw',
                     '--target', 'aarch64-apple-darwin', '--target', 'x86_64-apple-darwin',
                     '--', '-D', 'warnings']
# Under one, each cw runs beside the aarch64 test checks, in its own target folder.
jobserver = dict(CARGO_MAKEFLAGS='--jobserver-auth=3,4')
expected_cli_x86_64 = ['clippy', '--locked', '-p', 'codewire-cli-bin', '--bin', 'cw',
                       '--target', 'x86_64-apple-darwin', '--', '-D', 'warnings']
# Before them, the mutation proof of the CLI's spawn lint (#6242): one probe
# file linted for macOS with the CLI's clippy.toml, by the toolchain's
# clippy-driver (the probe's paths, made fresh each run, left out).
probe = [dict(tool='rustc', args=['--print', 'sysroot']),
         dict(tool='clippy-driver', args=['--edition', '2024', '--crate-type', 'lib', '--emit', 'metadata',
                                          '--target', 'aarch64-apple-darwin', '--out-dir', '-D', 'warnings'])]
with tempfile.TemporaryDirectory(prefix='codewire-darwin-cross-') as temporary:
    root = Path(temporary)
    binary = root / 'bin'
    binary.mkdir()
    trace = root / 'trace.jsonl'
    tool_source = '''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
tool = Path(sys.argv[0]).name
arguments = sys.argv[1:]
recorded = [a for a in arguments if not a.startswith('/')] if tool == 'clippy-driver' else arguments
with open(os.environ['DARWIN_FIXTURE_TRACE'], 'a') as output:
    output.write(json.dumps(dict(tool=tool, args=recorded)) + '\\n')
if tool == 'uname':
    print(os.environ.get('DARWIN_FIXTURE_HOST', 'Linux'))
elif tool == 'zig':
    print(os.environ.get('DARWIN_FIXTURE_ZIG', '0.15.2'))
    sys.exit(int(os.environ.get('DARWIN_FIXTURE_ZIG_STATUS', '0')))
elif tool == 'cargo-zigbuild' and arguments == ['--version']:
    print(os.environ.get('DARWIN_FIXTURE_ZIGBUILD', 'cargo-zigbuild 0.23.0'))
    sys.exit(int(os.environ.get('DARWIN_FIXTURE_ZIGBUILD_STATUS', '0')))
elif tool == 'cargo-zigbuild':
    assert os.environ['CARGO_ZIGBUILD_PYTHON_PATH'] == '/usr/bin/false'
    assert os.environ['CARGO_ZIGBUILD_ZIG_PATH'] == os.environ.get(
        'DARWIN_FIXTURE_EXPECT_ZIG', str(Path(sys.argv[0]).with_name('zig')))
    # Model only the selected compiler route; the real compilation is separate.
    os.environ['DARWIN_FIXTURE_PINNED_COMPILER'] = '1'
    os.execv(str(Path(sys.argv[0]).with_name('cargo')), ['cargo', *arguments])
elif tool == 'rustc':
    print(Path(sys.argv[0]).parent.parent / 'sysroot')
elif tool == 'clippy-driver':
    assert os.environ['CLIPPY_CONF_DIR'] == os.environ['DARWIN_FIXTURE_CLI_CONFIG']
    probe = Path(arguments[-3])
    assert probe.name == 'probe.rs' and 'Command::new' in probe.read_text()
    for _ in range(int(os.environ.get('DARWIN_FIXTURE_REFUSED', '3'))):
        print('error: use of a disallowed method `std::process::Command::new`', file=sys.stderr)
    sys.exit(int(os.environ.get('DARWIN_FIXTURE_PROBE_STATUS', '1')))
elif tool == 'cargo':
    if os.environ.get('DARWIN_FIXTURE_PINNED_COMPILER') != '1':
        print('fixture bare Cargo lacks the Darwin C compiler', file=sys.stderr)
        sys.exit(47)
    sys.exit(int(os.environ.get('DARWIN_FIXTURE_CHECK_STATUS', '0')))
else:
    raise AssertionError(tool)
'''
    (root / 'sysroot' / 'bin').mkdir(parents=True)
    for tool in (*(binary / name for name in ('uname', 'zig', 'cargo-zigbuild', 'cargo', 'rustc')),
                 root / 'sysroot' / 'bin' / 'clippy-driver'):
        tool.write_text(tool_source)
        tool.chmod(0o755)
    environment = dict(PATH=f'{binary}:{os.environ["PATH"]}', HOME=str(root),
                       DARWIN_FIXTURE_TRACE=str(trace),
                       DARWIN_FIXTURE_CLI_CONFIG=str(source / 'crates/codewire-cli'))
    cases = 0

    def run(extra=None, status=0, arguments=()):
        global cases
        cases += 1
        trace.write_text('')
        result = subprocess.run(['bash', str(check), *arguments],
                                env=dict(environment, **(extra or {})),
                                capture_output=True, text=True, timeout=600)
        records = [json.loads(line) for line in trace.read_text().splitlines()]
        assert result.returncode == status, (extra, result.returncode, result.stderr)
        if status == 1:
            assert '[darwin-cross] ERROR:' in result.stderr, result.stderr
            assert not any(r['tool'] == 'cargo' or
                           (r['tool'] == 'cargo-zigbuild' and r['args'] != ['--version'])
                           for r in records), records
        return records, result

    # Preserve the old check's exact argv. With no Darwin C compiler, the old
    # bare invocation fails; the wrapper supplies the compiler route, not a skip.
    bare = subprocess.run([str(binary / 'cargo'), *expected_check], env=environment,
                          capture_output=True, text=True, timeout=600)
    assert bare.returncode == 47 and 'lacks the Darwin C compiler' in bare.stderr
    for extra in ({}, dict(ZIG_VERSION='0.15.2', CARGO_ZIGBUILD_VERSION='0.23.0')):
        records, _ = run(extra)
        assert records == [dict(tool='uname', args=['-s']),
                           dict(tool='zig', args=['version']),
                           dict(tool='cargo-zigbuild', args=['--version']),
                           dict(tool='cargo-zigbuild', args=expected_check),
                           dict(tool='cargo', args=expected_check),
                           dict(tool='cargo-zigbuild', args=expected_vmm_tests),
                           dict(tool='cargo', args=expected_vmm_tests)], records
    records, _ = run(dict(DARWIN_FIXTURE_CHECK_STATUS='46'), status=46)
    assert records[-1] == dict(tool='cargo', args=expected_check)
    # Under a shared jobserver both checks run once, side by side, after the
    # version checks; a failure is still the exit status.
    def ran_once(records, args):
        return [r for r in records if r['args'] == args] == [
            dict(tool='cargo-zigbuild', args=args), dict(tool='cargo', args=args)]
    for status in (0, 46):
        records, _ = run(dict(jobserver, DARWIN_FIXTURE_CHECK_STATUS=str(status)), status=status)
        assert records[:3] == [dict(tool='uname', args=['-s']), dict(tool='zig', args=['version']),
                               dict(tool='cargo-zigbuild', args=['--version'])], records
        assert ran_once(records, expected_check) and ran_once(records, expected_vmm_tests), records
        assert len(records) == 7, records
    beside = (expected_cli, expected_cli_x86_64)
    def once(records, args):
        return [r for r in records if r['args'] == args] == [
            dict(tool='cargo-zigbuild', args=args), dict(tool='cargo', args=args)]
    records, result = run(arguments=['--cli'])
    assert records == [dict(tool='uname', args=['-s']),
                       dict(tool='zig', args=['version']),
                       dict(tool='cargo-zigbuild', args=['--version']),
                       *probe,
                       dict(tool='cargo-zigbuild', args=expected_cli_tests),
                       dict(tool='cargo', args=expected_cli_tests),
                       dict(tool='cargo-zigbuild', args=expected_bin_tests),
                       dict(tool='cargo', args=expected_bin_tests),
                       dict(tool='cargo-zigbuild', args=expected_cli_both),
                       dict(tool='cargo', args=expected_cli_both)], records
    records, _ = run(dict(DARWIN_FIXTURE_CHECK_STATUS='46'), status=46, arguments=['--cli'])
    assert records[-1] == dict(tool='cargo', args=expected_cli_tests), records
    records, result = run(jobserver, arguments=['--cli'])
    # Each cw runs once, beside the aarch64 test checks; those keep their order.
    assert all(once(records, args) for args in beside), records
    assert [r for r in records if r['args'] not in beside] == [
        dict(tool='uname', args=['-s']),
        dict(tool='zig', args=['version']),
        dict(tool='cargo-zigbuild', args=['--version']),
        *probe,
        dict(tool='cargo-zigbuild', args=expected_cli_tests),
        dict(tool='cargo', args=expected_cli_tests),
        dict(tool='cargo-zigbuild', args=expected_bin_tests),
        dict(tool='cargo', args=expected_bin_tests)], records
    assert 'macOS cw for aarch64 and x86_64' in result.stdout, result.stdout
    # A failing CLI test check stops the cw tests check and is the exit
    # status; both cw checks still finish.
    records, _ = run(dict(jobserver, DARWIN_FIXTURE_CHECK_STATUS='46'), status=46, arguments=['--cli'])
    chain = [r for r in records if r['args'] not in beside]
    assert chain[-1] == dict(tool='cargo', args=expected_cli_tests), records
    assert all(once(records, args) for args in beside), records
    # A probe the lint passes, or refuses only in part, fails before any
    # Cargo check starts.
    for extra in (dict(DARWIN_FIXTURE_PROBE_STATUS='0'), dict(DARWIN_FIXTURE_REFUSED='2'),
                  dict(DARWIN_FIXTURE_PROBE_STATUS='0', DARWIN_FIXTURE_REFUSED='0')):
        records, result = run(extra, status=1, arguments=['--cli'])
        assert records[-2:] == probe, records
        assert "the CLI's spawn lint refused" in result.stderr, result.stderr
    run(arguments=['--features', 'synthetic'], status=1)
    run(arguments=['--cli', '--features', 'synthetic'], status=1)
    run(dict(DARWIN_FIXTURE_HOST='Darwin'), status=1, arguments=['--cli'])
    run(dict(DARWIN_FIXTURE_HOST='Darwin'), status=1)
    for override in ('ZIG_VERSION', 'CARGO_ZIGBUILD_VERSION', 'DARWIN_FIXTURE_ZIG',
                     'DARWIN_FIXTURE_ZIGBUILD'):
        for value in ('', '0.0.0'):
            run({override: value}, status=1)
    for override in ('DARWIN_FIXTURE_ZIG_STATUS', 'DARWIN_FIXTURE_ZIGBUILD_STATUS'):
        run({override: '42'}, status=1)

    # Both cc-rs spellings and empty overrides must fail before Cargo starts.
    overrides = ['CC', 'CXX', 'AR', 'RANLIB', 'LD', 'TARGET_CC', 'TARGET_CXX',
                 'TARGET_AR', 'TARGET_RANLIB', 'TARGET_LD',
                 'CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER',
                 'CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER', 'SDKROOT', 'ZIG_COMMAND',
                 'CARGO_ZIGBUILD_ZIG_PATH', 'CARGO_ZIGBUILD_PYTHON_PATH',
                 'CARGO_ZIGBUILD_ZIG_VERSION', 'CARGO_ZIGBUILD_RUSTC_VERSION', 'CARGO']
    overrides += ['CARGO_BIN_EXE_cargo-zigbuild', 'LIBSQLITE3_SYS_USE_PKG_CONFIG',
                  'LIBSQLITE3_FLAGS', 'CFLAGS', 'CXXFLAGS', 'TARGET_CFLAGS', 'TARGET_CXXFLAGS']
    overrides += [f'{tool}_{target}' for tool in ('CFLAGS', 'CXXFLAGS')
                  for target in ('aarch64-apple-darwin', 'aarch64_apple_darwin',
                                 'x86_64-apple-darwin', 'x86_64_apple_darwin')]
    overrides += [f'{tool}_{target}' for tool in ('CC', 'CXX', 'AR', 'RANLIB', 'LD')
                  for target in ('aarch64-apple-darwin', 'aarch64_apple_darwin',
                                 'x86_64-apple-darwin', 'x86_64_apple_darwin')]
    for override in overrides:
        for value in ('', '/synthetic/override'):
            _, result = run({override: value}, status=1)
            assert f'unset inherited {override}' in result.stderr

    # The pinned Zig in its own install directory is used before `zig` on
    # PATH, so a PATH that holds another version does not stop the check; its
    # version is still checked.
    import platform
    pinned = root / '.local' / 'opt' / f'zig-{platform.machine()}-linux-0.15.2'
    pinned.mkdir(parents=True)
    pinned_zig = pinned / 'zig'
    pinned_zig.write_text('#!/bin/sh\necho "${DARWIN_FIXTURE_PINNED_ZIG:-0.15.2}"\n')
    pinned_zig.chmod(0o755)
    run({'DARWIN_FIXTURE_ZIG': '0.17.1', 'DARWIN_FIXTURE_EXPECT_ZIG': str(pinned_zig)})
    _, result = run({'DARWIN_FIXTURE_PINNED_ZIG': '0.17.1'}, status=1)
    assert 'installed Zig must be 0.15.2' in result.stderr, result.stderr
    shutil.rmtree(root / '.local')
    # Without it, another version on PATH is refused as before.
    _, result = run({'DARWIN_FIXTURE_ZIG': '0.17.1'}, status=1)
    assert 'installed Zig must be 0.15.2' in result.stderr, result.stderr

    # Missing tools are modeled with a private PATH: no ambient installation
    # can turn a missing-tool fixture into a real compiler invocation.
    essentials = root / 'essentials'
    essentials.mkdir()
    for name in ('bash', 'dirname', 'printenv', 'python3'):
        (essentials / name).symlink_to(shutil.which(name))
    saved_path = environment['PATH']
    environment['PATH'] = f'{binary}:{essentials}'
    for name in ('zig', 'cargo-zigbuild'):
        tool = binary / name
        parked = root / name
        tool.rename(parked)
        run(status=1)
        parked.rename(tool)
    environment['PATH'] = saved_path

    # These fixture pins must move atomically with the existing workflow pins.
    # The release Linux builds take theirs from local-runtime-sources.json
    # (build-cw-linux.sh, #3119), so their workflows carry none.
    for workflow in ('.gitea/workflows/ci.yaml',):
        content = (source / workflow).read_text()
        assert content.count('  ZIG_VERSION: 0.15.2\n') == 1, workflow
        assert content.count('  CARGO_ZIGBUILD_VERSION: 0.23.0\n') == 1, workflow
    for workflow in ('.gitea/workflows/cli-release.yaml', '.gitea/workflows/cw-release-dry-run.yaml'):
        assert 'ZIG_VERSION' not in (source / workflow).read_text(), workflow
    ci = (source / '.gitea/workflows/ci.yaml').read_text()
    transport = ci.split('\n  rust-transport:\n', 1)[1].split('\n  database:\n', 1)[0]
    assert 'CARGO_HOME: ${{ github.workspace }}/target/ci-rust-cargo-home' in transport
    setup = transport.split('      - name: Set up pinned Darwin C cross-check tools\n', 1)[1].split('      - name:', 1)[0]
    assert "tested_tree_receipt != 'accepted'" in setup
    assert "contains(needs.verification-selection.outputs.selection, '|transport_pkg_codewire_local_vmm|')" in setup
    install = 'cargo install --locked cargo-zigbuild --version "$CARGO_ZIGBUILD_VERSION"'
    export = 'echo "$CARGO_HOME/bin" >> "$GITHUB_PATH"'
    assert install in setup and export in setup and setup.index(install) < setup.index(export)
    assert 'scripts/ci/setup/pinned-tool.sh "$zig_url" "$ZIG_X86_64_LINUX_SHA256"' in setup
    # Rust checks runs the --cli check when the cw package changes (#3119
    # A13), and the local VMM's Darwin check, with the installed
    # cargo-zigbuild on PATH from the build folder's Cargo home (infra#1632:
    # the checks run in Build test archives, beside the legs (BUILD_ONCE_CHECKS,
    # infra#1534 lever 3), each Darwin check in its own target folder and
    # cargo-zigbuild wrapper folder, since the checks run at once (#3494).
    assert '\n  cw-release-assets:\n' not in ci
    compile_job = ci.split('\n  rust-compile:\n', 1)[1].split('\n  rust-checks:\n', 1)[0]
    checks_job = ci.split('\n  rust-checks:\n', 1)[1].split('\n  rust-packages:\n', 1)[0]
    assert 'check-darwin-cross.sh' not in compile_job
    assert 'check-darwin-cross.sh' not in checks_job
    cw_selected = "needs.verification-selection.outputs.cw_package_selected == 'true'"
    main_push = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    assert f"      BUILD_ONCE_CHECKS: ${{{{ {main_push} && 'true' || 'false' }}}}\n" in compile_job
    for job, run_name, command, expect_main_gate in (
        (compile_job, 'Run the build legs', 'build-once.sh build', True),
        (checks_job, 'Run the Rust checks', 'build-once.sh checks', False),
    ):
        setup = job.split('      - name: Set up pinned Darwin C cross-check tools\n', 1)[1].split('      - name:', 1)[0]
        assert "tested_tree_receipt != 'accepted'" in setup and cw_selected in setup
        assert "contains(needs.verification-selection.outputs.selection, '|transport_pkg_codewire_local_vmm|')" in setup
        assert (main_push in setup) == expect_main_gate
        assert install in setup and export in setup and setup.index(install) < setup.index(export)
        assert 'scripts/ci/setup/pinned-tool.sh "$zig_url" "$ZIG_X86_64_LINUX_SHA256"' in setup
        run = job.split(f'      - name: {run_name}\n', 1)[1].split('      - name:', 1)[0]
        assert "CW_PACKAGE_SELECTED: ${{ needs.verification-selection.outputs.cw_package_selected }}" in run
        assert f'run: scripts/ci/setup/{command}' in run
        assert job.index('Bring the warm build folder to this commit') < job.index('Set up pinned Darwin C cross-check tools')
        assert job.index('Set up pinned Darwin C cross-check tools') < job.index(f'- name: {run_name}')
    script = (source / 'scripts/ci/verify/run-rust-checks.sh').read_text()
    assert ("phase 'cw Darwin cross-check' env CARGO_TARGET_DIR=\"$cw_darwin_target\" \\\n"
            "    CARGO_ZIGBUILD_CACHE_DIR=\"$cw_darwin_target\" \\\n"
            "    scripts/ci/verify/check-darwin-cross.sh --cli") in script
    assert 'CARGO_TARGET_DIR="$darwin_target" CODEWIRE_DESKTOP_CARGO_TARGET_DIR="$desktop_target" \\\n      CARGO_ZIGBUILD_CACHE_DIR="$darwin_target"' in script
    once = (source / 'scripts/ci/setup/build-once.sh').read_text()
    assert 'RUST_CHECKS_DARWIN_TARGET_DIR="$work/targets/darwin"' in once
    assert 'RUST_CHECKS_CW_DARWIN_TARGET_DIR="$work/targets/darwin_cw"' in once
    print(f'Darwin cross-check wrapper: {cases} cases passed; old bare check rejected')
PY
