#!/usr/bin/env bash
# Runs bin/codewire.sh the way herdr does (HERDR_* in the environment) against
# stub `cw` and `herdr`, and checks the commands it runs. Zero jq dependency;
# runs ShellCheck when installed.
# Usage: integrations/herdr/tests/test-plugin.sh
set -euo pipefail
plugin="$(cd "$(dirname "$0")/.." && pwd)"
script="$plugin/bin/codewire.sh"

work="$(mktemp -d "${TMPDIR:-/tmp}/herdr-codewire.XXXXXX")"
trap 'rm -rf "$work"' EXIT
stub="$work/bin"
log="$work/calls"
mkdir "$stub"
passed=0

fail() { printf 'FAIL: %s\n' "$*" >&2; [ ! -s "$log" ] || sed 's/^/  call: /' "$log" >&2; exit 1; }
ok() { passed=$((passed + 1)); printf 'ok   %s\n' "$*"; }

# STUB_PICKER is what `cw ui --picker --emit-target` prints.
# STUB_PANES is what `herdr pane list` prints.
# STUB_STATUS is every stub's exit status.
cat >"$stub/cw" <<'EOF'
#!/bin/sh
printf 'cw %s\n' "$*" >>"$STUB_LOG"
case " $* " in
  *" --picker --emit-target "*)
    if [ -n "${STUB_PICKER:-}" ]; then
      printf '%s\n' "$STUB_PICKER"
    fi
    ;;
esac
exit "${STUB_STATUS:-0}"
EOF
cat >"$stub/herdr" <<'EOF'
#!/bin/sh
printf 'herdr %s\n' "$*" >>"$STUB_LOG"
if [ "${1:-}" = pane ] && [ "${2:-}" = list ]; then
  if [ -n "${STUB_PANES:-}" ]; then
    printf '%s\n' "$STUB_PANES"
  fi
fi
exit "${STUB_STATUS:-0}"
EOF
chmod +x "$stub/cw" "$stub/herdr"
# A stub that cannot run, as under a noexec TMPDIR, would let the actions reach
# the real cw and create real environments: stop first.
[ "$(PATH="$stub:$PATH" command -v cw)" = "$stub/cw" ] || {
  echo "test-plugin: the stub cw in $stub cannot run (a noexec TMPDIR?); set TMPDIR to a directory that allows executing files" >&2
  exit 1
}

run() { # args..., with stdin passed through
  : >"$log"
  env PATH="$stub:$PATH" STUB_LOG="$log" HERDR_BIN_PATH="$stub/herdr" HERDR_PLUGIN_ID=codewire \
    HERDR_WORKSPACE_ID=w1 HERDR_PANE_ID=w1:p1 sh "$script" "$@"
}
expect() { # exact call
  grep -qxF -- "$1" "$log" || fail "expected the call: $1"
}
no_calls() { [ ! -s "$log" ] || fail "expected no calls"; }

# Actions open the matching pane where it belongs (and never inject HERDR_AGENT=claude).
run open environments </dev/null
expect "herdr plugin pane open --plugin codewire --entrypoint environments --focus"
run open shell </dev/null
expect "herdr plugin pane open --plugin codewire --entrypoint shell --focus --workspace w1"
run open agent CW_AGENT=claude </dev/null
expect "herdr plugin pane open --plugin codewire --entrypoint agent --focus --env CW_AGENT=claude --workspace w1"
! grep -q 'HERDR_AGENT=claude' "$log" || fail "HERDR_AGENT=claude must not be injected"
run open agent CW_AGENT=codex </dev/null
expect "herdr plugin pane open --plugin codewire --entrypoint agent --focus --env CW_AGENT=codex --workspace w1"
run open agent CW_AGENT=agy </dev/null
expect "herdr plugin pane open --plugin codewire --entrypoint agent --focus --env CW_AGENT=agy --workspace w1"
run open doctor </dev/null
expect "herdr plugin pane open --plugin codewire --entrypoint doctor --focus --target-pane w1:p1 --direction right"
run open action CW_ACTION=msg </dev/null
expect "herdr plugin pane open --plugin codewire --entrypoint action --focus --env CW_ACTION=msg --env CW_SOURCE_PANE=w1:p1 --target-pane w1:p1 --direction right"
ok "actions open picker overlay, shell/agent tabs, doctor split, and active-pane action split without HERDR_AGENT=claude"

# The environments overlay delegates to `cw ui --picker --emit-target` (zero jq).
STUB_PICKER="$(printf 'attach\tcloud\tweb\tsess-42\tclaude')" run pane environments </dev/null
expect "cw ui --picker --emit-target"
expect "herdr plugin pane open --plugin codewire --entrypoint attach --focus --env CW_ENV=web --env CW_PLACEMENT=cloud --env CW_SESSION_ID=sess-42 --workspace w1"
ok "picker selection opens an attach tab with CW_ENV, CW_PLACEMENT, and CW_SESSION_ID"

# Selecting a session already open in a Herdr pane focuses that pane instead of duplicating it.
STUB_PICKER="$(printf 'attach\tlocal\tapi-dev\tsess-99\tcodex')" \
  STUB_PANES="w1:p7 cw_env=api-dev cw_placement=local cw_session=codex sess-99" \
  run pane environments </dev/null
expect "herdr pane focus w1:p7"
! grep -q 'plugin pane open' "$log" || fail "duplicate tab opened when pane already attached"
ok "selecting an already-attached session focuses its existing Herdr pane"

# Canceling the picker exits cleanly without opening a tab.
STUB_PICKER="" run pane environments </dev/null
expect "cw ui --picker --emit-target"
! grep -q '^herdr' "$log" || fail "canceled picker should not invoke herdr"
ok "canceling the picker exits cleanly with no herdr calls"

# Attach, shell, and multi-agent panes.
CW_ENV=web CW_PLACEMENT=cloud CW_SESSION_ID=sess-42 run pane attach </dev/null
expect "cw --cloud attach web --session sess-42 --view screen"
CW_ENV=app CW_PLACEMENT=local run pane attach </dev/null
expect "cw --local attach app --view screen"
CW_ENV=web CW_PLACEMENT=cloud run pane shell </dev/null
expect "cw --cloud shell web"
CW_ENV=app CW_PLACEMENT=local CW_AGENT=claude run pane agent </dev/null
expect "cw --local run claude --in app"
CW_ENV=app CW_PLACEMENT=local CW_AGENT=codex run pane agent </dev/null
expect "cw --local run codex --in app"
CW_ENV=app CW_PLACEMENT=local CW_AGENT=agy run pane agent </dev/null
expect "cw --local run agy --in app"
run pane shell </dev/null
expect "cw shell"
run pane agent </dev/null
expect "cw run claude"
ok "attach (--view screen), shell, and claude/codex/agy panes invoke cw cleanly"

# Active-pane managed-agent and sandbox actions resolve cw_env/cw_placement/cw_session from herdr pane list.
pane_meta="w1:p1 cw_env=api-dev cw_placement=local cw_session=claude"
printf 'run tests\n\n' | CW_ACTION=msg CW_SOURCE_PANE=w1:p1 STUB_PANES="$pane_meta" run pane action >/dev/null
expect "cw --local msg api-dev --session claude run tests"
printf 'focus on auth\n\n' | CW_ACTION=steer CW_SOURCE_PANE=w1:p1 STUB_PANES="$pane_meta" run pane action >/dev/null
expect "cw --local steer api-dev --session claude focus on auth"
printf '\n' | CW_ACTION=interrupt CW_SOURCE_PANE=w1:p1 STUB_PANES="$pane_meta" run pane action >/dev/null
expect "cw --local interrupt api-dev --session claude"
printf '\n' | CW_ACTION=ports CW_SOURCE_PANE=w1:p1 STUB_PANES="$pane_meta" run pane action >/dev/null
expect "cw --local ports api-dev"
CW_ACTION=vscode CW_SOURCE_PANE=w1:p1 STUB_PANES="$pane_meta" run pane action </dev/null
expect "cw --local vscode api-dev"
printf 'before-refactor\n\n' | CW_ACTION=snapshot CW_SOURCE_PANE=w1:p1 STUB_PANES="$pane_meta" run pane action >/dev/null
expect "cw --local snapshot create api-dev before-refactor"
ok "active-pane msg, steer, interrupt, ports, vscode, and snapshot resolve pane metadata"

# Failure and validation handling.
if printf '\n' | STUB_STATUS=3 CW_ENV=web CW_PLACEMENT=cloud run pane shell >"$work/out" 2>&1; then
  fail "a failed cw shell exited zero"
fi
grep -q 'exited with status 3' "$work/out" || fail "a failed pane did not say so: $(cat "$work/out")"
if CW_PLACEMENT=elsewhere run pane shell </dev/null >/dev/null 2>&1; then fail "an unknown placement ran"; fi
no_calls
if CW_AGENT=unknown run pane agent </dev/null >/dev/null 2>&1; then fail "an unknown agent ran"; fi
no_calls
ok "a failure stays on screen; unknown placement or agent runs nothing"

if command -v shellcheck >/dev/null; then
  shellcheck -s sh "$script" || fail "shellcheck"
  ok "shellcheck passes"
fi

printf 'PASS: %d checks\n' "$passed"
