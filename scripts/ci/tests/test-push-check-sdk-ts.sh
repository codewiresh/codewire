#!/usr/bin/env bash
# The fast push check runs the TypeScript SDK unit suites (which compile both
# libs/sdk-ts/src and packages/codewire-proto-ts/src and assert proto
# descriptor coverage) whenever proto/*, libs/sdk-ts/* or
# packages/codewire-proto-ts/* change. Node/npm are stubbed so the fixture
# proves selection, conditional npm ci, failure propagation, missing-node
# diagnostics and non-selection without touching the network.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/push-check-sdk-ts.XXXXXX")"
trap 'rm -rf "$work"' EXIT

fail() {
  printf '[test-push-check-sdk-ts] ERROR: %s\n' "$*" >&2
  exit 1
}

repo="$work/repo"
mkdir -p "$repo/scripts/dev" "$repo/scripts/ci/verify" "$repo/scripts/checks" \
  "$repo/proto/codewire/v1" "$repo/libs/sdk-ts/src" "$repo/libs/sdk-ts/scripts" \
  "$repo/packages/codewire-proto-ts/src/gen/codewire/v1" "$repo/docs" \
  "$work/bin" "$work/gopath/bin"
install -m 755 "$ROOT/scripts/dev/preflight-push.sh" "$repo/scripts/dev/preflight-push.sh"
cat >"$repo/scripts/checks/repo_checks.py" <<'PY'
import os, sys
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
work = os.environ.get("FIXTURE_WORK")
if work:
    with open(os.path.join(work, "repo-checks-calls"), "a", encoding="utf-8") as fh:
        fh.write(cmd + "\n")
    if cmd == "connect-edge-routing" and os.path.exists(os.path.join(work, "fail-connect-edge-routing")):
        print("::error::connect edge routing: proto service codewire.v1.NewService is neither owned, pending, nor unrouted", file=sys.stderr)
        sys.exit(1)
    if cmd == "key-method-classes" and os.path.exists(os.path.join(work, "fail-key-method-classes")):
        print("::error::key method classes: /codewire.v1.EnvironmentService/NewMethod is not in crates/codewire-server-core/src/connect/admission/method_classes.rs", file=sys.stderr)
        sys.exit(1)
sys.exit(0)
PY
printf 'import sys; sys.exit(0)\n' >"$repo/scripts/checks/proto_breaking.py"
printf "readonly BUF_VERSION='1.0.0'\n" >"$repo/scripts/ci/verify/run-product-verification.sh"
install -m 644 "$ROOT/scripts/dev/preflight-lock.sh" "$repo/scripts/dev/preflight-lock.sh"
export PREFLIGHT_LOCK_FILE="$work/preflight.lock"
install -m 644 "$ROOT/scripts/dev/cpu-slice.sh" "$repo/scripts/dev/cpu-slice.sh"
export CODEWIRE_CPU_SLOT=fixture
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/dev/preflight-environment.sh"
chmod 755 "$repo/scripts/dev/preflight-environment.sh"

mkdir -p "$repo/scripts/checks/contracts" "$repo/scripts/checks/repo_policy"
printf '{}\n' >"$repo/scripts/checks/contracts/connect-edge-ownership.json"
printf '# key_method_classes fixture\n' >"$repo/scripts/checks/repo_policy/key_method_classes.py"
: >"$repo/proto/codewire/v1/environment.proto"
: >"$repo/libs/sdk-ts/src/convert.ts"
: >"$repo/libs/sdk-ts/scripts/run-tests.mjs"
printf '{}\n' >"$repo/libs/sdk-ts/package-lock.json"
: >"$repo/packages/codewire-proto-ts/src/gen/codewire/v1/environment_pb.ts"
: >"$repo/docs/notes.md"

cat >"$work/gopath/bin/buf" <<'SH'
#!/usr/bin/env bash
if [ "${1:-}" = --version ]; then
  printf '1.0.0\n'
fi
exit 0
SH
chmod 755 "$work/gopath/bin/buf"

cat >"$work/bin/go" <<'SH'
#!/usr/bin/env bash
if [ "${1:-}" = env ] && [ "${2:-}" = GOPATH ]; then
  printf '%s\n' "$FIXTURE_WORK/gopath"
  exit 0
fi
exit 0
SH
chmod 755 "$work/bin/go"

cat >"$work/bin/bun" <<'SH'
#!/usr/bin/env bash
exit 0
SH
chmod 755 "$work/bin/bun"

cat >"$work/bin/npm" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FIXTURE_WORK/npm-calls"
mkdir -p node_modules/typescript
printf '{}\n' >node_modules/.package-lock.json
exit 0
SH
chmod 755 "$work/bin/npm"

cat >"$work/bin/node" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FIXTURE_WORK/node-calls"
if [ -e "$FIXTURE_WORK/fail-sdk-ts" ]; then
  echo 'missing descriptor field in convert.ts' >&2
  exit 1
fi
exit 0
SH
chmod 755 "$work/bin/node"

push_check() {
  printf '%s\n' "$@" >"$work/changed"
  : >"$work/npm-calls"
  : >"$work/node-calls"
  : >"$work/repo-checks-calls"
  (cd "$work" && FIXTURE_WORK="$work" PATH="$work/bin:$PATH" \
    "$repo/scripts/dev/preflight-push.sh" "$work/changed" HEAD "$work/ran") >"$work/out" 2>&1
}

# 1. A proto change installs missing sdk-ts node_modules and runs sdk-ts-tests, connect-edge-routing, and key-method-classes.
push_check proto/codewire/v1/environment.proto ||
  { cat "$work/out" >&2; fail 'a proto change failed sdk-ts-tests'; }
grep -qx sdk-ts-tests "$work/ran" || fail 'a proto change did not run sdk-ts-tests'
grep -qx connect-edge-routing "$work/ran" || fail 'a proto change did not run connect-edge-routing'
grep -qx key-method-classes "$work/ran" || fail 'a proto change did not run key-method-classes'
grep -qxF connect-edge-routing "$work/repo-checks-calls" ||
  fail 'a proto change did not invoke repo_checks.py connect-edge-routing'
grep -qxF key-method-classes "$work/repo-checks-calls" ||
  fail 'a proto change did not invoke repo_checks.py key-method-classes'
grep -qxF 'ci --silent --install-links --ignore-scripts' "$work/npm-calls" ||
  { cat "$work/npm-calls" >&2; fail 'missing node_modules did not trigger npm ci --ignore-scripts'; }
grep -qxF 'scripts/run-tests.mjs' "$work/node-calls" ||
  { cat "$work/node-calls" >&2; fail 'sdk-ts-tests did not run scripts/run-tests.mjs'; }

# 2. A warm worktree skips npm ci when package-lock.json is not newer.
push_check libs/sdk-ts/src/convert.ts ||
  { cat "$work/out" >&2; fail 'an sdk-ts change failed with warm node_modules'; }
grep -qx sdk-ts-tests "$work/ran" || fail 'an sdk-ts change did not run sdk-ts-tests'
if [ -s "$work/npm-calls" ]; then
  cat "$work/npm-calls" >&2
  fail 'warm node_modules unnecessarily re-ran npm ci --ignore-scripts'
fi
grep -qxF 'scripts/run-tests.mjs' "$work/node-calls" ||
  fail 'warm sdk-ts-tests did not run scripts/run-tests.mjs'

# 3. Generated proto-ts changes also run sdk-ts-tests.
push_check packages/codewire-proto-ts/src/gen/codewire/v1/environment_pb.ts ||
  { cat "$work/out" >&2; fail 'a proto-ts change failed sdk-ts-tests'; }
grep -qx sdk-ts-tests "$work/ran" || fail 'a proto-ts change did not run sdk-ts-tests'

# 4. A failing SDK suite fails the push check with the error output.
touch "$work/fail-sdk-ts"
if push_check proto/codewire/v1/environment.proto; then
  fail 'a failing sdk-ts suite passed the push check'
fi
grep -Fq 'push check sdk-ts-tests FAILED' "$work/out" ||
  fail 'the failure did not name sdk-ts-tests'
grep -Fq 'missing descriptor field in convert.ts' "$work/out" ||
  fail 'the failure did not surface the test error'
rm "$work/fail-sdk-ts"

# 5. Missing node fails with a clear diagnostic.
mkdir -p "$work/no-node-bin"
for tool in bash date dirname env grep paste python3 sed tr uname; do
  if p="$(command -v "$tool" 2>/dev/null)"; then
    ln -sf "$p" "$work/no-node-bin/$tool"
  fi
done
printf '%s\n' libs/sdk-ts/src/convert.ts >"$work/changed"
if (cd "$work" && PATH="$work/no-node-bin" \
    "$repo/scripts/dev/preflight-push.sh" "$work/changed" HEAD "$work/ran") >"$work/out" 2>&1; then
  fail 'missing node passed sdk-ts-tests'
fi
grep -Fq 'push-check: sdk-ts-tests requires node (>=22) on PATH' "$work/out" ||
  { cat "$work/out" >&2; fail 'missing node did not print a clear diagnostic'; }

# 6. An unrelated docs change does not run sdk-ts-tests, connect-edge-routing, or key-method-classes.
push_check docs/notes.md || { cat "$work/out" >&2; fail 'a docs change failed'; }
if grep -qx sdk-ts-tests "$work/ran"; then
  fail 'a docs change ran sdk-ts-tests'
fi
if grep -qx connect-edge-routing "$work/ran"; then
  fail 'a docs change ran connect-edge-routing'
fi
if grep -qx key-method-classes "$work/ran"; then
  fail 'a docs change ran key-method-classes'
fi
if [ -s "$work/node-calls" ] || [ -s "$work/npm-calls" ]; then
  fail 'a docs change invoked node or npm'
fi

# 7. Failing connect-edge-routing fails proto pushes, and ownership JSON edits trigger it alone.
touch "$work/fail-connect-edge-routing"
if push_check proto/codewire/v1/environment.proto; then
  fail 'a failing connect-edge-routing check passed a proto push'
fi
grep -Fq 'push check connect-edge-routing FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'connect-edge-routing failure did not name connect-edge-routing'; }
grep -Fq 'neither owned, pending, nor unrouted' "$work/out" ||
  { cat "$work/out" >&2; fail 'connect-edge-routing failure did not surface the error'; }
rm "$work/fail-connect-edge-routing"

push_check scripts/checks/contracts/connect-edge-ownership.json ||
  { cat "$work/out" >&2; fail 'connect-edge-ownership.json change failed'; }
grep -qx connect-edge-routing "$work/ran" ||
  fail 'connect-edge-ownership.json change did not run connect-edge-routing'
if grep -qx sdk-ts-tests "$work/ran"; then
  fail 'connect-edge-ownership.json-only change unnecessarily ran sdk-ts-tests'
fi

# 8. Failing key-method-classes fails proto pushes, and checker edits trigger it alone.
touch "$work/fail-key-method-classes"
if push_check proto/codewire/v1/environment.proto; then
  fail 'a failing key-method-classes check passed a proto push'
fi
grep -Fq 'push check key-method-classes FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'key-method-classes failure did not name key-method-classes'; }
grep -Fq 'is not in crates/codewire-server-core/src/connect/admission/method_classes.rs' "$work/out" ||
  { cat "$work/out" >&2; fail 'key-method-classes failure did not surface the error'; }
rm "$work/fail-key-method-classes"

push_check scripts/checks/repo_policy/key_method_classes.py ||
  { cat "$work/out" >&2; fail 'key_method_classes.py change failed'; }
grep -qx key-method-classes "$work/ran" ||
  fail 'key_method_classes.py change did not run key-method-classes'
if grep -qx sdk-ts-tests "$work/ran"; then
  fail 'key_method_classes.py-only change unnecessarily ran sdk-ts-tests'
fi
if grep -qx connect-edge-routing "$work/ran"; then
  fail 'key_method_classes.py-only change unnecessarily ran connect-edge-routing'
fi

printf '[test-push-check-sdk-ts] proto, sdk-ts and proto-ts changes run sdk-ts-tests, connect-edge-routing and key-method-classes, warm node_modules skips npm ci --ignore-scripts, failures and missing node report clearly\n'
