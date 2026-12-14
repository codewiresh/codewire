#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
RUNNER="$ROOT/scripts/ci/verify/run-design-fixtures.sh"
mkdir -p "$ROOT/.tmp"
TMP="$(mktemp -d "$ROOT/.tmp/design-fixtures-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() {
  printf '[test-run-design-fixtures] ERROR: %s\n' "$*" >&2
  exit 1
}

# Write a Playwright JSON report with one spec per "project:status[:untagged]"
# argument. A mobile-project spec carries the @mobile tag unless untagged; the
# report names a tag without its "@".
report() {
  local name="$1"
  shift
  python3 - "$TMP/$name.json" "$@" <<'PY'
import json
import sys

path, *results = sys.argv[1:]
specs = []
for index, result in enumerate(results):
    project, status, *untagged = result.split(":")
    specs.append({
        "title": f"case {index}",
        "file": "ssr-dashboard.fixture.ssr.ts",
        "tags": ["mobile"] if project == "design-fixtures-mobile" and not untagged else [],
        "tests": [{"projectName": project, "status": status}],
    })
with open(path, "w", encoding="utf-8") as handle:
    json.dump({"suites": [{"title": "fixture", "specs": specs, "suites": []}], "errors": []}, handle)
PY
}

accepts() {
  local name="$1"
  "$RUNNER" --check-report "$TMP/$name.json" >"$TMP/$name.out" 2>&1 ||
    fail "$name was rejected: $(cat "$TMP/$name.out")"
}

rejects() {
  local name="$1" expected="$2"
  if "$RUNNER" --check-report "$TMP/$name.json" >"$TMP/$name.out" 2>&1; then
    fail "$name was accepted"
  fi
  grep -Fq -- "$expected" "$TMP/$name.out" ||
    fail "$name did not report '$expected': $(cat "$TMP/$name.out")"
}

report passing design-fixtures-desktop:expected design-fixtures-mobile:expected
accepts passing
report flaky design-fixtures-desktop:flaky design-fixtures-mobile:expected
accepts flaky
grep -Fq 'design-fixtures-desktop 1 passed, 1 flaky' "$TMP/flaky.out" || fail 'flaky tests were not reported'

report empty
rejects empty 'design-fixtures-desktop ran no passing tests'
report one-project design-fixtures-desktop:expected
rejects one-project 'design-fixtures-mobile ran no passing tests'
report skipped design-fixtures-desktop:expected design-fixtures-mobile:expected design-fixtures-mobile:skipped
rejects skipped 'design-fixtures-mobile skipped'
report failed design-fixtures-desktop:unexpected design-fixtures-desktop:expected design-fixtures-mobile:expected
rejects failed 'design-fixtures-desktop unexpected'
# The mobile project runs only the tests tagged @mobile
# (e2e/helpers/design-fixtures-mobile.ts): an untagged one there means its
# grep was lost, and every fixture test runs twice again.
report untagged design-fixtures-desktop:expected design-fixtures-mobile:expected design-fixtures-mobile:expected:untagged
rejects untagged 'design-fixtures-mobile ran a test without @mobile'
report foreign design-fixtures-desktop:expected design-fixtures-mobile:expected dashboard-ssr-desktop:expected
rejects foreign "unexpected project 'dashboard-ssr-desktop'"
printf '{not json' >"$TMP/unreadable.json"
rejects unreadable 'unreadable Playwright report'
python3 -c 'import json,sys; json.dump({"suites": [], "errors": [{"message": "config failed\nstack"}]}, open(sys.argv[1], "w"))' "$TMP/errors.json"
rejects errors 'run error: config failed'
# The network decision (#3043): a private namespace whenever unshare -rn can
# bring its loopback up, otherwise a loud host-network fallback with the reason.
stubs="$TMP/stubs"
mkdir -p "$stubs/failing" "$stubs/working"
printf '#!/bin/sh\necho "unshare: unshare failed: Operation not permitted" >&2\nexit 1\n' >"$stubs/failing/unshare"
printf '#!/bin/sh\nexit 0\n' >"$stubs/working/unshare"
printf '#!/bin/sh\nexit 0\n' >"$stubs/working/ip"
cp "$stubs/working/ip" "$stubs/failing/ip"
chmod +x "$stubs"/*/*
[ "$(PATH="$stubs/failing:$PATH" "$RUNNER" --network)" = 'network namespace unavailable: unshare: unshare failed: Operation not permitted; running on the host network' ] ||
  fail 'a failing user namespace did not fall back loudly with its reason'
[ "$(PATH="$stubs/working:$PATH" "$RUNNER" --network)" = 'private network namespace (loopback only)' ] ||
  fail 'a working user namespace was not used'
if unshare -rn ip link set lo up 2>/dev/null; then
  [ "$("$RUNNER" --network)" = 'private network namespace (loopback only)' ] ||
    fail 'this runner can create a network namespace but the gate would not use it'
fi
grep -Fq 'exec unshare -rn env CODEWIRE_DESIGN_FIXTURES_NETNS=inside' "$RUNNER" ||
  fail 'the gate does not enter the network namespace it decides on'
DESIGN_FIXTURES_NETWORK='network namespace unavailable: reason; running on the host network' "$RUNNER" --check-report "$TMP/passing.json" >"$TMP/fallback.out" 2>&1 ||
  fail 'a host-network run was rejected'
grep -Fq '[design-fixtures] WARNING: network namespace unavailable: reason; running on the host network' "$TMP/fallback.out" ||
  fail 'the host-network fallback is missing from the run summary'
DESIGN_FIXTURES_NETWORK='private network namespace (loopback only)' "$RUNNER" --check-report "$TMP/passing.json" >"$TMP/private.out" 2>&1 ||
  fail 'a private-network run was rejected'
grep -Fq '[design-fixtures] network: private network namespace (loopback only)' "$TMP/private.out" ||
  fail 'the private network is missing from the run summary'

# A failed run keeps its report and its failing tests' results for Standard's
# upload; a passing run removes what an earlier failure left and keeps
# nothing (#4678).
work="$TMP/run" kept="$TMP/kept"
mkdir -p "$work/test-results/case-a" "$kept"
printf '{"suites": []}\n' >"$work/report.json"
printf 'trace\n' >"$work/test-results/case-a/trace.zip"
"$RUNNER" --keep-diagnostics "$work" "$kept" 1 >"$TMP/keep.out" 2>&1 ||
  fail "a failed run's diagnostics were not kept: $(cat "$TMP/keep.out")"
cmp -s "$work/report.json" "$kept/report.json" || fail "a failed run did not keep its report"
cmp -s "$work/test-results/case-a/trace.zip" "$kept/test-results/case-a/trace.zip" ||
  fail "a failed run did not keep its failing test's trace"
grep -Fq "kept the failed run's report and traces in $kept" "$TMP/keep.out" || fail 'the kept diagnostics were not named'
"$RUNNER" --keep-diagnostics "$work" "$kept" 0 >"$TMP/keep-pass.out" 2>&1 || fail 'a passing run failed to clear diagnostics'
[ ! -e "$kept" ] || fail 'a passing run left diagnostics behind'
rm -rf "$work/test-results"
"$RUNNER" --keep-diagnostics "$work" "$kept" 1 >/dev/null 2>&1 || fail 'a failed run without test results was refused'
[ -f "$kept/report.json" ] && [ ! -e "$kept/test-results" ] || fail 'a failed run without test results kept the wrong files'
# The gate asks for the failing tests' light traces and the browser log, and
# keeps the log out of the job (scripts/ci/verify/run-design-fixtures.sh).
for expected in 'CODEWIRE_PLAYWRIGHT_FAILURE_TRACE=1' 'DEBUG=pw:browser' '--reporter=line,json --quiet' \
    '--output="$work/test-results"' 'keep_diagnostics "$work" "$DIAGNOSTICS" "$status"'; do
  grep -Fq -- "$expected" "$RUNNER" || fail "the gate no longer runs with $expected"
done

if "$RUNNER" unexpected-argument >"$TMP/usage.out" 2>&1; then
  fail 'runner accepted an unexpected argument'
fi

# Sharded runs (#7840): Playwright shards across projects in order, so a single
# shard may cover only one project (e.g. desktop on shard 1/2), while still
# failing on 0 total passing tests, any failure/skip, untagged mobile test,
# foreign project, or invalid shard specification.
"$RUNNER" --check-report "$TMP/one-project.json" --shard 1/2 >"$TMP/shard-one-project.out" 2>&1 ||
  fail "sharded one-project report was rejected: $(cat "$TMP/shard-one-project.out")"
grep -Fq '[design-fixtures] shard: 1/2' "$TMP/shard-one-project.out" ||
  fail 'sharded summary did not report its shard'
CODEWIRE_DESIGN_FIXTURE_SHARD=2/2 "$RUNNER" --check-report "$TMP/passing.json" >"$TMP/shard-env.out" 2>&1 ||
  fail "env-sharded passing report was rejected: $(cat "$TMP/shard-env.out")"
grep -Fq '[design-fixtures] shard: 2/2' "$TMP/shard-env.out" ||
  fail 'env-sharded summary did not report its shard'
if "$RUNNER" --check-report "$TMP/one-project.json" --shard 1/1 >"$TMP/shard-1-of-1.out" 2>&1; then
  fail '1/1 shard accepted a missing project'
fi
grep -Fq 'design-fixtures-mobile ran no passing tests' "$TMP/shard-1-of-1.out" ||
  fail "1/1 shard did not report missing mobile project: $(cat "$TMP/shard-1-of-1.out")"
if "$RUNNER" --check-report "$TMP/empty.json" --shard 1/2 >"$TMP/shard-empty.out" 2>&1; then
  fail 'sharded empty report was accepted'
fi
grep -Fq 'shard 1/2 ran no passing tests' "$TMP/shard-empty.out" ||
  fail "sharded empty report did not report zero passing tests: $(cat "$TMP/shard-empty.out")"
for bad_case in skipped failed untagged foreign; do
  if "$RUNNER" --check-report "$TMP/$bad_case.json" --shard 1/2 >"$TMP/shard-$bad_case.out" 2>&1; then
    fail "sharded $bad_case report was accepted"
  fi
done
for bad_shard in 0/2 3/2 1/0 abc 1/ /2; do
  if "$RUNNER" --check-report "$TMP/passing.json" --shard "$bad_shard" >"$TMP/bad-shard.out" 2>&1; then
    fail "runner accepted invalid shard '$bad_shard'"
  fi
  if CODEWIRE_DESIGN_FIXTURE_SHARD="$bad_shard" "$RUNNER" --check-report "$TMP/passing.json" >"$TMP/bad-shard-env.out" 2>&1; then
    fail "runner accepted invalid env shard '$bad_shard'"
  fi
done
grep -Fq 'CODEWIRE_DESIGN_FIXTURE_SHARD="$shard"' "$RUNNER" ||
  fail 'network namespace re-exec does not preserve CODEWIRE_DESIGN_FIXTURE_SHARD'

# Static fixtures omit <link rel="icon">, so browsers request /favicon.ico
# asynchronously after load. design-system-server.py must serve the brand icon
# for /favicon.ico rather than 404ing and racing console-error assertions, while
# still returning 404 for genuinely missing paths.
python3 - "$ROOT" <<'PY' || fail 'design-system-server.py /favicon.ico contract failed'
import importlib.util
from functools import partial
from pathlib import Path
import sys
import threading
import urllib.error
import urllib.request

root = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location(
    "design_system_server", root / "scripts" / "dev" / "design-system-server.py"
)
module = importlib.util.module_from_spec(spec)
assert spec is not None and spec.loader is not None
spec.loader.exec_module(module)


class QuietHandler(module.DesignSystemHandler):
    def log_message(self, format, *args):
        pass


handler = partial(QuietHandler, directory=str(module.DESIGN_ROOT))
server = module.bind(module.port_range("0"), handler)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    expected = (root / "packages" / "codewire-design" / "assets" / "brand-icon.svg").read_bytes()

    with urllib.request.urlopen(f"{origin}/favicon.ico") as resp:
        assert resp.status == 200, f"expected 200 for /favicon.ico, got {resp.status}"
        ctype = resp.headers.get("Content-Type", "")
        assert ctype.startswith("image/svg+xml"), f"unexpected Content-Type {ctype!r}"
        body = resp.read()
        assert body == expected, "favicon body did not match brand-icon.svg"

    with urllib.request.urlopen(f"{origin}/reference/fixtures/create-sandbox-locked.html") as resp:
        assert resp.status == 200, f"expected 200 for create-sandbox-locked.html, got {resp.status}"

    try:
        urllib.request.urlopen(f"{origin}/definitely-missing-fixture-asset")
    except urllib.error.HTTPError as err:
        assert err.code == 404, f"expected 404 for missing path, got {err.code}"
    else:
        raise AssertionError("expected 404 for missing path")
finally:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)
PY

printf '[test-run-design-fixtures] report judgement: pass, flaky, network namespace and fallback, empty, missing project, skipped, failed, untagged mobile, foreign project, unreadable and run errors; failure diagnostics kept and cleared; design-system-server /favicon.ico serves 200\n'
