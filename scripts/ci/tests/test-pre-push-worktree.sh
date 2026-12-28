#!/usr/bin/env bash
# The fast pre-push hook (#3119 step 2.3): every branch push runs the push
# check, main takes changes only through pull requests, deletions need no
# check, and a release tag push checks only local facts: its signature, that
# it is on main, the workspace pin and the support pair. Pull-request CI is the
# merge gate; nothing local records a receipt. The real environment precheck is
# exercised at the end.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
mkdir -p "$ROOT/.tmp"
TMP="$(mktemp -d "$ROOT/.tmp/pre-push-worktree.XXXXXX")"
bg_pids=()
gpg_root=""
environment_ok_tmp=""
noexec_dir=""
cleaned_up=0

track_pid() {
  bg_pids+=("$1")
}

untrack_pid() {
  local target="$1" pid
  local -a remaining=()
  for pid in ${bg_pids[@]+"${bg_pids[@]}"}; do
    [ "$pid" = "$target" ] || remaining+=("$pid")
  done
  if [ "${#remaining[@]}" -gt 0 ]; then
    bg_pids=("${remaining[@]}")
  else
    bg_pids=()
  fi
}

stop_pids() {
  local pid child
  local -a pids=("$@") children=()
  [ "${#pids[@]}" -gt 0 ] || return 0
  if command -v pgrep >/dev/null 2>&1; then
    for pid in "${pids[@]}"; do
      while IFS= read -r child; do
        [ -z "$child" ] || children+=("$child")
      done < <(pgrep -P "$pid" 2>/dev/null || true)
    done
  fi
  for pid in "${pids[@]}"; do
    kill -TERM "$pid" 2>/dev/null || true
    kill -CONT "$pid" 2>/dev/null || true
  done
  for pid in "${pids[@]}"; do
    wait "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.05
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
    untrack_pid "$pid"
  done
  for child in ${children[@]+"${children[@]}"}; do
    if kill -0 "$child" 2>/dev/null; then
      kill -TERM "$child" 2>/dev/null || true
      kill -CONT "$child" 2>/dev/null || true
      for _ in $(seq 1 50); do
        kill -0 "$child" 2>/dev/null || break
        sleep 0.05
      done
      kill -0 "$child" 2>/dev/null && kill -KILL "$child" 2>/dev/null || true
    fi
  done
}

remove_signing_keys() { # stop both keys' agents, then delete their homes
  local home
  [ -n "$gpg_root" ] || return 0
  for home in release other; do
    [ ! -d "$gpg_root/$home" ] || GNUPGHOME="$gpg_root/$home" gpgconf --kill all 2>/dev/null || true
  done
  rm -rf "$gpg_root"
  gpg_root=""
}

cleanup() {
  [ "$cleaned_up" -eq 0 ] || return 0
  cleaned_up=1
  local -a pending=()
  [ "${#bg_pids[@]}" -eq 0 ] || pending=("${bg_pids[@]}")
  if [ "${#pending[@]}" -gt 0 ]; then
    stop_pids "${pending[@]}"
  fi
  remove_signing_keys
  [ -z "$environment_ok_tmp" ] || rm -rf -- "$environment_ok_tmp" || true
  [ -z "$noexec_dir" ] || rm -rf -- "$noexec_dir" || true
  chmod -R u+w "$TMP" 2>/dev/null || true
  rm -rf "$TMP" || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_slot_holder() { # SLOT_DIR -> starts a sleep 300 slot holder; sets REPLY to its PID
  env -u CODEWIRE_CPU_SLOT CODEWIRE_CPU_SLOT_DIR="$1" CODEWIRE_CPU_SLOT_ONLY=1 \
    CODEWIRE_CPU_DISK_FLOOR_GB=0 \
    "$ROOT/scripts/dev/workstation-cpu.sh" build -- sleep 300 &
  REPLY=$!
  track_pid "$REPLY"
}
# The hook reads push refs from any non-terminal stdin. Cases that push refs
# pipe them in explicitly; every other invocation must see EOF.
exec </dev/null
ORIGINAL_TMPDIR="${TMPDIR:-/tmp}"
mkdir -p "$TMP/tmpdir"
export TMPDIR="$TMP/tmpdir"

fail() {
  printf '[test-pre-push-worktree] ERROR: %s\n' "$*" >&2
  exit 1
}

# Self-test mode for verifying EXIT/INT/TERM cleanup while build slots are held
# and a stopped waiter is in line, without duplicating the fixture setup above.
if [ -n "${PREFLIGHT_TEST_TRAP_MODE:-}" ]; then
  slots="$TMP/build-slots"
  for _ in 1 2 3; do start_slot_holder "$slots"; done
  for _ in $(seq 1 600); do
    [ "$(cat "$slots"/[123].holder 2>/dev/null | grep -c 'sleep 300')" -eq 3 ] && break
    sleep 0.1
  done
  [ "$(cat "$slots"/[123].holder | grep -c 'sleep 300')" -eq 3 ] || fail 'trap case holders did not take the three slots'
  env -u CODEWIRE_CPU_SLOT CODEWIRE_CPU_SLOT_DIR="$slots" CODEWIRE_CPU_SLOT_ONLY=1 \
    CODEWIRE_CPU_DISK_FLOOR_GB=0 \
    "$ROOT/scripts/dev/workstation-cpu.sh" build -- true &
  stopped_waiter=$!
  track_pid "$stopped_waiter"
  for _ in $(seq 1 600); do
    [ "$(find "$slots/queue" -type f 2>/dev/null | wc -l)" -eq 1 ] && break
    sleep 0.1
  done
  [ "$(find "$slots/queue" -type f 2>/dev/null | wc -l)" -eq 1 ] || fail 'trap case waiter took no ticket'
  kill -STOP "$stopped_waiter"
  printf '%s\n' "$slots" >"${PREFLIGHT_TEST_TRAP_SLOTS_FILE:?}.tmp"
  mv "${PREFLIGHT_TEST_TRAP_SLOTS_FILE}.tmp" "$PREFLIGHT_TEST_TRAP_SLOTS_FILE"
  case "$PREFLIGHT_TEST_TRAP_MODE" in
    fail) fail 'intentional failure while build slots are held' ;;
    signal) while :; do sleep 0.1; done ;;
    *) fail "unknown PREFLIGHT_TEST_TRAP_MODE: $PREFLIGHT_TEST_TRAP_MODE" ;;
  esac
fi

assert_contains() {
  local name="$1" output="$2" expected="$3"
  grep -Fq -- "$expected" <<<"$output" || {
    printf '[test-pre-push-worktree] %s missing: %s\n%s\n' "$name" "$expected" "$output" >&2
    exit 1
  }
}

assert_not_contains() {
  local name="$1" output="$2" unexpected="$3"
  if grep -Fq -- "$unexpected" <<<"$output"; then
    printf '[test-pre-push-worktree] %s unexpectedly contained: %s\n%s\n' "$name" "$unexpected" "$output" >&2
    exit 1
  fi
}

# A fixture checkout with the real hook, preflight and push check. Tools,
# the environment precheck and the release checks are synthetic and log here.
repo="$TMP/checkout"
log="$TMP/tools.log"
git init -q -b main "$repo"
git -C "$repo" config user.name 'Preflight Fixture'
git -C "$repo" config user.email preflight-fixture@codewire.invalid
git -C "$repo" config tag.gpgSign false
mkdir -p "$repo"/{.githooks,docs,scripts/dev/kind,scripts/ci/select,scripts/ci/verify,scripts/ci/tests} \
  "$repo"/{scripts/ci/release,scripts/ci/images,scripts/checks/contracts,crates/codewire-cli/src,crates/codewire-cli-bin/src,crates/codewire-oidc/src,crates/codewire-orchestration-worker/src} "$TMP/bin"
for path in .githooks/pre-push scripts/dev/pre-push.sh scripts/dev/preflight.sh \
    scripts/dev/preflight-push.sh scripts/dev/install-hooks.sh scripts/dev/cpu-slice.sh \
    scripts/dev/preflight-lock.sh \
    scripts/ci/select/select-verification.sh scripts/ci/select/main-push-switch.sh \
    scripts/ci/verify/resolve-cargo-target-dir.sh scripts/ci/verify/shellcheck-baseline.sh; do
  install -m 755 "$ROOT/$path" "$repo/$path"
done
install -m 755 "$ROOT/scripts/checks/repo_checks.py" "$repo/scripts/checks/repo_checks.py"
printf 'import sys; sys.exit(0)\n' >"$repo/scripts/ci/verify/database-test-coverage.py"
cat > "$repo/scripts/dev/kind/test-selected.sh" <<'EOF'
#!/usr/bin/env bash
map_token() {
  case "$token" in
    rust_pkg_codewire_cli | rust_pkg_codewire_cli_bin | rust_pkg_codewire_orchestration_worker) want fixture ;;
    rust_pkg_* | transport_pkg_*) ;;
  esac
}
EOF
chmod 755 "$repo/scripts/dev/kind/test-selected.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/ci/verify/check-workspace-hack.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/ci/tests/test-select-verification.sh"
chmod 755 "$repo/scripts/ci/verify/check-workspace-hack.sh" \
  "$repo/scripts/ci/tests/test-select-verification.sh"
cp -R "$ROOT/scripts/checks/repo_policy" "$repo/scripts/checks/"
rm -rf "$repo/scripts/checks/repo_policy/__pycache__"
cat > "$repo/scripts/checks/repo_policy/os-splits.toml" <<'EOF'
[groups.fixture]
reason = "fixture test split"

[files]

[dependencies]
EOF
cat > "$repo/scripts/checks/contracts/permanent-raw-surface-policy.json" <<'EOF'
{
  "$comment": "fixture permanent raw surface policy",
  "schema_version": 1,
  "allowed_raw_routes": [
    "/.well-known/openid-configuration",
    "/healthz",
    "/readyz"
  ],
  "required_server_fragments": {
    "crates/codewire-orchestration-worker/src/lib.rs": [
      "// fixture worker"
    ]
  },
  "oidc_config_route_count": 1,
  "client_raw_v1_suffixes": [
    "/terminal"
  ]
}
EOF
# The fixture omits crates/codewire-mesh and proto/, so permanent-raw-surface
# skips only the nested mesh freeze check while exercising the real raw-route scanner.
printf '\ndef check_mesh_surface_freeze(args):\n    return 0\n' >> "$repo/scripts/checks/repo_policy/mesh.py"
printf '.tmp/\n__pycache__/\n' > "$repo/.gitignore"
printf '[workspace]\nmembers = ["crates/codewire-cli", "crates/codewire-orchestration-worker"]\n' > "$repo/Cargo.toml"
printf '[package]\nname = "codewire-cli"\nversion = "0.0.0"\n' > "$repo/crates/codewire-cli/Cargo.toml"
printf '// fixture crate\n' > "$repo/crates/codewire-cli/src/lib.rs"
printf '[package]\nname = "codewire-cli-bin"\nversion = "0.0.0"\n' > "$repo/crates/codewire-cli-bin/Cargo.toml"
printf 'fn main() {}\n' > "$repo/crates/codewire-cli-bin/src/main.rs"
printf 'impl Default for EndpointPaths { fn default() -> Self { Self { a: "/.well-known/openid-configuration" } } }\n' \
  > "$repo/crates/codewire-oidc/src/discovery.rs"
printf 'pub fn mount(path: &str) { Router::new().route(path, get(h)); }\n' \
  > "$repo/crates/codewire-oidc/src/transport.rs"
printf '[package]\nname = "codewire-orchestration-worker"\nversion = "0.0.0"\n' \
  > "$repo/crates/codewire-orchestration-worker/Cargo.toml"
printf '// fixture worker\n' > "$repo/crates/codewire-orchestration-worker/src/lib.rs"
printf 'select_local_rust_cache() { return 1; }\n' > "$repo/scripts/ci/verify/local-rust-cache.sh"
stub() { # PATH BODY: an executable that logs its name and arguments, then runs BODY
  printf '#!/usr/bin/env bash\nset -euo pipefail\nprintf "%%s %%s\\n" "%s" "$*" >> "${PREFLIGHT_TEST_TOOL_LOG:?}"\n%s\n' \
    "$(basename "$1")" "$2" > "$repo/$1"
  chmod +x "$repo/$1"
}
stub scripts/dev/preflight-environment.sh ''
stub scripts/ci/verify/check-darwin-cross.sh ''
stub scripts/ci/verify/run-product-verification.sh \
  '[ "$1" != policy-parts ] || { printf "policy-repo\n"; exit 0; }
[ "$1" != "${PREFLIGHT_TEST_FAIL_FAMILY:-}" ] || exit 42'
stub scripts/ci/verify/run-integration-verification.sh ''
printf 'import os, sys\nopen(os.environ["PREFLIGHT_TEST_TOOL_LOG"], "a").write("workspace-image-pin %%s\\n" %% sys.argv[1:])\n' \
  > "$repo/scripts/ci/images/workspace-image-pin.py"
stub scripts/ci/release/verify-release-support-pair.sh ''
printf 'import os, sys\nopen(os.environ["PREFLIGHT_TEST_TOOL_LOG"], "a").write("preflight-release-receipts %%s\\n" %% sys.argv[1:])\nif os.environ.get("PREFLIGHT_TEST_FAIL_RECEIPTS") == "1":\n    sys.stderr.write("preflight: release tag commit is missing required Forgejo receipts\\n")\n    raise SystemExit(1)\n' \
  > "$repo/scripts/dev/preflight-release-receipts.py"
cat > "$TMP/bin/tool-stub" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# The selector reads the crate graph; the fixture workspace has no edges.
if [ "$(basename "$0")" = cargo ] && [ "${1:-}" = metadata ]; then
  printf '{"packages":[]}\n'
  exit 0
fi
printf '%s %s\n' "$(basename "$0")" "$*" >> "${PREFLIGHT_TEST_TOOL_LOG:?}"
[ "$(basename "$0")" != cargo ] || [ "${1:-}" != "${PREFLIGHT_TEST_CARGO_FAIL:-}" ] || exit 9
EOF
chmod +x "$TMP/bin/tool-stub"
for tool in bun cargo rustc supplychain; do ln -s tool-stub "$TMP/bin/$tool"; done
export PATH="$TMP/bin:$PATH" PREFLIGHT_TEST_TOOL_LOG="$log"
# The workstation CPU helper is a stub logging to its own file, and the fixture
# names the cgroup it reads, so no case moves this test's own processes.
cpu_log="$TMP/cpu.log"
cat > "$TMP/bin/codewire-cpu" <<EOF
#!/usr/bin/env bash
printf '%s\\n' "\$*" >> "$cpu_log"
exit "\${CPU_STUB_EXIT:-0}"
EOF
chmod +x "$TMP/bin/codewire-cpu"
printf '0::/user.slice/user-1000.slice/session-2.scope\n' > "$TMP/cgroup-outside"
printf '0::/cwvmtest.slice/codewire-vmtest-1-1.scope\n' > "$TMP/cgroup-inside"
export CPU_SLICE_CGROUP_FILE="$TMP/cgroup-outside"
# The workstation-wide preflight lock (#4215) lives here for the fixture, never
# at the real ~/.cache path another session's push may hold.
export PREFLIGHT_LOCK_FILE="$TMP/preflight.lock"
printf 'base\n' > "$repo/docs/base.md"
git -C "$repo" add -A && git -C "$repo" -c commit.gpgsign=false commit -q -m 'test: seed'
git init -q --bare "$TMP/remote.git"
git -C "$repo" remote add origin "$TMP/remote.git"
git -C "$repo" push -q -u origin main
(cd "$repo" && scripts/dev/install-hooks.sh >/dev/null)
dispatcher="$repo/.git/codewire-hooks/pre-push"
cmp "$repo/.githooks/pre-push" "$dispatcher" || fail 'installed dispatcher differs from its source'

push() { # REF -> the push output; status is the push's
  : > "$log"
  (cd "$repo" && git push -q origin "$1" 2>&1)
}

# A branch push runs the push check for its changed crate, every time.
printf '// change\n' >> "$repo/crates/codewire-cli/src/lib.rs"
git -C "$repo" -c commit.gpgsign=false commit -qam 'feat: change'
output="$(push HEAD:refs/heads/feature)" || fail "a branch push failed: $output"
assert_contains branch_push "$(cat "$log")" 'cargo fmt'
# The push check is the fast one: it compiles nothing. Clippy and the unit
# tests are pull-request CI's, and the push says so.
assert_not_contains branch_push_fast "$(cat "$log")" 'cargo clippy'
assert_not_contains branch_push_fast "$(cat "$log")" 'cargo test'
assert_contains branch_push_fast "$output" 'left to pull-request CI: rust-clippy,rust-unit-tests-lib,darwin-cross-cli (PREFLIGHT_PUSH_COMPILES=1 runs them here)'
output="$(push HEAD:refs/heads/feature-again)" || fail "a repeat push failed: $output"
assert_contains repeat_push "$(cat "$log")" 'cargo fmt'
# Asked to, it runs them here as well, and a failure there refuses the push.
export PREFLIGHT_PUSH_COMPILES=1
output="$(push HEAD:refs/heads/feature-compiled)" || fail "a compiling branch push failed: $output"
assert_contains compiled_push "$(cat "$log")" 'cargo clippy'
assert_contains compiled_push "$(cat "$log")" 'cargo test'
assert_contains compiled_push "$(cat "$log")" 'check-darwin-cross.sh --cli'
assert_not_contains compiled_push "$output" 'left to pull-request CI'
# A failing push check refuses the push.
if output="$(PREFLIGHT_TEST_CARGO_FAIL=clippy push HEAD:refs/heads/broken)"; then
  fail 'a failing push check let the push through'
fi
assert_contains failed_push "$output" 'pre-push: push check failed; fix it and push again'
# An unlisted public IP literal in a changed file fails the push check locally.
git -C "$repo" checkout -q -b bad-ip origin/main
printf 'endpoint = "9.9.%s.%s:53"\n' 9 9 > "$repo/docs/endpoint.md"
git -C "$repo" add docs/endpoint.md && git -C "$repo" -c commit.gpgsign=false commit -qm 'docs: bad ip'
if output="$(push HEAD:refs/heads/bad-ip)"; then
  fail 'an unlisted public IP literal passed the push check'
fi
assert_contains bad_ip_push "$output" 'public address literals: unlisted public IP literals found'
assert_contains bad_ip_push "$output" 'push check public-address-literals FAILED'
printf 'endpoint = "203.0.113.5:53"\n' > "$repo/docs/endpoint.md"
git -C "$repo" -c commit.gpgsign=false commit -qam 'docs: documentation ip'
output="$(push HEAD:refs/heads/good-ip)" || fail "a documentation IP literal failed the push check: $output"
assert_contains good_ip_push "$output" 'public-address-literals'
git -C "$repo" checkout -q main
git -C "$repo" branch -q -D bad-ip
# An unrecorded single-OS target_os split in a CLI crate fails the push check locally.
git -C "$repo" checkout -q -b bad-os-split origin/main
printf '#[cfg(target_os = "linux")]\npub fn only_linux() {}\n' >> "$repo/crates/codewire-cli/src/lib.rs"
git -C "$repo" -c commit.gpgsign=false commit -qam 'feat: unrecorded os split'
if output="$(push HEAD:refs/heads/bad-os-split)"; then
  fail 'an unrecorded os-splits violation passed the push check'
fi
assert_contains bad_os_split_push "$output" 'os-splits: crates/codewire-cli/src/lib.rs has 1 Linux-or-macOS-only lines'
assert_contains bad_os_split_push "$output" 'push check os-splits FAILED'
cat > "$repo/scripts/checks/repo_policy/os-splits.toml" <<'EOF'
[groups.fixture]
reason = "fixture test split"

[files]
"crates/codewire-cli/src/lib.rs" = { group = "fixture", count = 1 }

[dependencies]
EOF
git -C "$repo" -c commit.gpgsign=false commit -qam 'chore: record os split'
output="$(push HEAD:refs/heads/good-os-split)" || fail "a recorded os-splits entry failed the push check: $output"
assert_contains good_os_split_push "$output" 'os-splits'
git -C "$repo" checkout -q main
git -C "$repo" branch -q -D bad-os-split
# An unapproved raw .route(...) in a control-plane service crate fails the push check locally.
git -C "$repo" checkout -q -b bad-raw-route origin/main
printf 'pub fn mock() { Router::new().route("/api/v1/mock-unapproved", get(handler)); }\n' \
  >> "$repo/crates/codewire-orchestration-worker/src/lib.rs"
git -C "$repo" -c commit.gpgsign=false commit -qam 'feat: unapproved raw route'
if output="$(push HEAD:refs/heads/bad-raw-route)"; then
  fail 'an unapproved permanent-raw-surface route passed the push check'
fi
assert_contains bad_raw_route_push "$output" 'permanent raw surface: unapproved raw routes: ["/api/v1/mock-unapproved"]'
assert_contains bad_raw_route_push "$output" 'push check permanent-raw-surface FAILED'
printf '// fixture worker\n#[cfg(test)]\nmod tests { fn mock() { Router::new().route("/api/v1/mock-unapproved", get(handler)); } }\n' \
  > "$repo/crates/codewire-orchestration-worker/src/lib.rs"
git -C "$repo" -c commit.gpgsign=false commit -qam 'test: gate mock route under cfg(test)'
output="$(push HEAD:refs/heads/good-raw-route)" || fail "a cfg(test) mock route failed the push check: $output"
assert_contains good_raw_route_push "$output" 'permanent-raw-surface'
git -C "$repo" checkout -q main
git -C "$repo" branch -q -D bad-raw-route
# Main takes changes only through pull requests.
if output="$(push HEAD:refs/heads/main)"; then fail 'a direct push to main was accepted'; fi
assert_contains main_push "$output" 'main takes changes only through pull requests'
# Deletions need no check; several refs at once are refused.
output="$(push :refs/heads/feature)" || fail "a deletion was refused: $output"
[ ! -s "$log" ] || fail 'a deletion ran tools'
if output="$(push 'HEAD:refs/heads/one' 2>&1 && cd "$repo" && git push -q origin HEAD:refs/heads/two HEAD:refs/heads/three 2>&1)"; then
  fail 'a multi-ref push was accepted'
fi
assert_contains multi_ref "$output" 'multi-ref pushes are unsupported'
# Only the checked-out commit can be checked.
git -C "$repo" branch -q other HEAD~1
if output="$(push other:refs/heads/other)"; then fail 'a commit not checked out was pushed'; fi
assert_contains not_checked_out "$output" 'is not checked out here'
# A release tag push checks only local facts and needs no Forgejo token: just
# tag and push (#2892). Release selection reverifies the tag before publishing.
# Remote main is now two commits, so the seed is an ancestor of it.
git -C "$TMP/remote.git" fetch -q "$repo" main:main
seed="$(git -C "$repo" rev-parse HEAD~1)"
side="$(git -C "$repo" commit-tree 'HEAD^{tree}' -p HEAD -m 'side: never on main')"
signing_key() { # HOME_DIR: a throwaway OpenPGP signing key; prints its fingerprint
  mkdir -m 700 "$1"
  GNUPGHOME="$1" gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'Synthetic release tagger <synthetic@example.invalid>' ed25519 sign never 2>/dev/null
  GNUPGHOME="$1" gpg --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }'
}
# GnuPG sockets live in GNUPGHOME, so keep it short.
gpg_root="$(mktemp -d "$ORIGINAL_TMPDIR/ppw-gpg.XXXXXX")"
release_key="$(signing_key "$gpg_root/release")"
other_key="$(signing_key "$gpg_root/other")"
export GNUPGHOME="$gpg_root/release"
signed_tag() { # TAG COMMIT [KEY_HOME KEY]
  GNUPGHOME="${3:-$GNUPGHOME}" git -C "$repo" -c gpg.format=openpgp \
    -c user.signingkey="${4:-$release_key}" \
    tag -s -m "release $1" "$1" "$2"
}
assert_tag_push_passes() { # NAME TAG
  local output
  output="$(push "refs/tags/$2")" || fail "$1: a release tag push failed: $output"
  assert_contains "$1" "$output" 'preflight: signed release tag on main'
  assert_contains "$1" "$(cat "$log")" 'workspace-image-pin'
  assert_contains "$1" "$(cat "$log")" 'verify-release-support-pair.sh'
  assert_contains "$1" "$(cat "$log")" 'preflight-release-receipts'
  if grep -q '^cargo ' "$log"; then fail "$1: a release tag push ran the push check"; fi
}
assert_tag_push_refused() { # NAME TAG EXPECTED
  local output
  if output="$(push "refs/tags/$2")"; then fail "$1: a release tag push was accepted: $output"; fi
  assert_contains "$1" "$output" "$3"
  assert_not_contains "$1" "$(cat "$log")" 'verify-release-support-pair.sh'
}
# A signed tag at main or on main pushes once pin, support pair and Forgejo
# receipts pass; missing receipts refuse the push before reaching the remote.
signed_tag v9.9.9 HEAD
(unset GITEA_TOKEN GITHUB_SERVER_URL; assert_tag_push_passes tag_at_main v9.9.9)
signed_tag v9.9.8 "$seed"
(unset GITEA_TOKEN GITHUB_SERVER_URL; assert_tag_push_passes tag_on_main v9.9.8)
signed_tag v9.9.10 HEAD
if output="$(PREFLIGHT_TEST_FAIL_RECEIPTS=1 push refs/tags/v9.9.10)"; then
  fail 'missing_receipts: a release tag missing Forgejo receipts was accepted'
fi
assert_contains missing_receipts "$output" 'release commit is missing required Forgejo receipts'
assert_contains missing_receipts "$(cat "$log")" 'preflight-release-receipts'
# A commit that is not on the remote's main is refused.
signed_tag v9.9.7 "$side"
assert_tag_push_refused tag_off_main v9.9.7 "which is not on origin's main"
# An unsigned or lightweight tag is refused.
git -C "$repo" tag -a -m 'release v9.9.6' v9.9.6 HEAD
assert_tag_push_refused unsigned_tag v9.9.6 'release tag signature does not verify'
git -C "$repo" tag v9.9.5 HEAD
assert_tag_push_refused lightweight_tag v9.9.5 'release tag is not an annotated tag'
# A tag signed by a key the pusher's keyring does not hold is refused.
signed_tag v9.9.4 HEAD "$gpg_root/other" "$other_key"
assert_tag_push_refused unknown_key_tag v9.9.4 'release tag signature does not verify'
# A signed tag whose content was altered after signing is refused.
signed_tag v9.9.3-signed HEAD
git -C "$repo" cat-file tag v9.9.3-signed | sed 's/^tag v9.9.3-signed$/tag v9.9.3/; s/^release v9.9.3-signed$/release v9.9.3 altered/' \
  > "$TMP/altered-tag"
git -C "$repo" update-ref refs/tags/v9.9.3 "$(git -C "$repo" mktag < "$TMP/altered-tag")"
assert_tag_push_refused altered_tag v9.9.3 'release tag signature does not verify'

# An SSH-signed release tag verifies against scripts/ci/trust/allowed_signers (#3013).
mkdir -p "$repo/scripts/ci/trust"
ssh-keygen -q -t ed25519 -N '' -C 'pre-push-trusted' -f "$TMP/ssh_trusted"
ssh-keygen -q -t ed25519 -N '' -C 'pre-push-untrusted' -f "$TMP/ssh_untrusted"
printf 'n@noeljackson.com %s\n' "$(cat "$TMP/ssh_trusted.pub")" >"$repo/scripts/ci/trust/allowed_signers"
git -C "$repo" -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen \
  -c "user.signingkey=$TMP/ssh_trusted" tag -s -m 'release v9.9.11' v9.9.11 HEAD
(unset GITEA_TOKEN GITHUB_SERVER_URL; assert_tag_push_passes ssh_signed_tag v9.9.11)
git -C "$repo" -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen \
  -c "user.signingkey=$TMP/ssh_untrusted" tag -s -m 'release v9.9.12' v9.9.12 HEAD
assert_tag_push_refused ssh_untrusted_tag v9.9.12 \
  'release tag signature does not verify against scripts/ci/trust/allowed_signers'
rm -f "$repo/scripts/ci/trust/allowed_signers"

# A Go module version tag under libs/ (#3512) needs only to be annotated and
# on the remote's main: no signature, no release checks, no push check.
module_tag() { # TAG COMMIT
  git -C "$repo" -c tag.gpgsign=false tag -a -m "module $1" "$1" "$2"
}
module_tag libs/gen-go/v0.1.0 HEAD
output="$(push refs/tags/libs/gen-go/v0.1.0)" || fail "module_tag_on_main: refused: $output"
if grep -q -E '^cargo |verify-release-support-pair' "$log"; then
  fail 'module_tag_on_main: a module tag push ran the push check or the release checks'
fi
# A version already on the remote is never moved, even by a forced push.
git -C "$repo" -c tag.gpgsign=false tag -f -a -m 'module moved' libs/gen-go/v0.1.0 "$seed" >/dev/null
if output="$(cd "$repo" && : > "$log" && git push -q -f origin refs/tags/libs/gen-go/v0.1.0 2>&1)"; then
  fail "module_tag_moved: a forced move was accepted: $output"
fi
assert_contains module_tag_moved "$output" 'libs/gen-go/v0.1.0 is already on origin; a Go module version is never moved'
module_tag libs/sdk-go/v0.1.0 "$seed"
output="$(push refs/tags/libs/sdk-go/v0.1.0)" || fail "module_tag_earlier_main: refused: $output"
module_tag libs/sdk-go/v0.0.9 "$side"
if output="$(push refs/tags/libs/sdk-go/v0.0.9)"; then fail "module_tag_off_main: accepted: $output"; fi
assert_contains module_tag_off_main "$output" "libs/sdk-go/v0.0.9 names $(git -C "$repo" rev-parse "$side"), which is not on origin's main"
git -C "$repo" tag libs/gen-go/v0.0.8 HEAD
if output="$(push refs/tags/libs/gen-go/v0.0.8)"; then fail "module_tag_lightweight: accepted: $output"; fi
assert_contains module_tag_lightweight "$output" 'libs/gen-go/v0.0.8 is not an annotated tag'
module_tag libs/other/v1.0.0 HEAD
if output="$(push refs/tags/libs/other/v1.0.0)"; then fail "module_tag_other_library: accepted: $output"; fi
assert_contains module_tag_other_library "$output" 'is not checked out here'
remove_signing_keys
unset GNUPGHOME
# The retired merge qualification flags are gone.
for retired in --for-merge --emit-receipt; do
  if (cd "$repo" && scripts/dev/preflight.sh "$retired" >/dev/null 2>&1); then
    fail "preflight accepted the retired $retired"
  fi
done
# --all runs every selected family and stops on the first failure.
output="$(cd "$repo" && scripts/dev/preflight.sh --all 2>&1)" || fail "preflight --all failed: $output"
assert_contains all_families "$(cat "$log" 2>/dev/null; printf '%s' "$output")" 'every selected family passed'
if output="$(cd "$repo" && PREFLIGHT_TEST_FAIL_FAMILY=rust scripts/dev/preflight.sh --all 2>&1)"; then
  fail 'preflight --all passed a failing family'
fi
assert_contains all_failure "$output" 'preflight: Rust verification FAILED'

# Preflight moves itself into the workstation CPU slice (#4126): from outside
# it, never when already inside, never in CI, never for --explain, and a
# failing helper leaves the run going.
# Also outside any build slot this test itself may run in.
on_workstation() { env -u CI -u GITHUB_ACTIONS -u CODEWIRE_CPU_SLOT "$@"; }
: > "$cpu_log"
output="$(cd "$repo" && on_workstation scripts/dev/preflight.sh --all 2>&1)" ||
  fail "preflight outside the slice failed: $output"
grep -Eqx 'run [0-9]+' "$cpu_log" || fail "preflight did not move itself into the slice: $(cat "$cpu_log")"
assert_contains slice_enter "$output" 'preflight: moved into cwvmtest.slice'
for case in inside ci explain; do
  : > "$cpu_log"
  case "$case" in
    inside) (cd "$repo" && CPU_SLICE_CGROUP_FILE="$TMP/cgroup-inside" on_workstation scripts/dev/preflight.sh --all >/dev/null 2>&1) ;;
    ci) (cd "$repo" && CI=true scripts/dev/preflight.sh --all >/dev/null 2>&1) ;;
    explain) (cd "$repo" && on_workstation scripts/dev/preflight.sh --explain >/dev/null 2>&1) ;;
  esac || fail "preflight ($case) failed"
  [ ! -s "$cpu_log" ] || fail "preflight ($case) called the CPU helper: $(cat "$cpu_log")"
done
output="$(cd "$repo" && CPU_STUB_EXIT=1 on_workstation scripts/dev/preflight.sh --all 2>&1)" ||
  fail "a failing CPU helper failed preflight: $output"
assert_contains slice_failure "$output" 'preflight: codewire-cpu run failed; running outside cwvmtest.slice'

# The cases below are about a push that compiles (PREFLIGHT_PUSH_COMPILES=1,
# set above and kept): its heavy steps and the lock or build slot they take.
# Heavy push checks queue behind another heavy preflight on the workstation
# (#4215): a push with a Rust change says whom it waits for, repeats it with
# the time waited, and at its bound runs without the lock instead of failing;
# a light push and a CI run never wait; once the holder ends, the push takes
# the lock and names itself.
if command -v flock >/dev/null 2>&1; then
  ( exec 9>>"$PREFLIGHT_LOCK_FILE"; flock 9; exec sleep 120 ) &
  lock_holder=$!
  track_pid "$lock_holder"
  for _ in $(seq 1 600); do flock -n "$PREFLIGHT_LOCK_FILE" true 2>/dev/null || break; sleep 0.1; done
  printf 'push check rust-clippy in /elsewhere (pid %s, since 00:00:00Z)\n' "$lock_holder" > "$PREFLIGHT_LOCK_FILE.holder"
  output="$(PREFLIGHT_LOCK_WAIT_SECONDS=2 PREFLIGHT_LOCK_REPORT_SECONDS=1 \
    on_workstation git -C "$repo" push -q origin HEAD:refs/heads/locked 2>&1)" ||
    fail "a heavy push failed when its wait for the lock ran out: $output"
  assert_contains lock_wait "$output" "is waiting for push check rust-clippy in /elsewhere (pid $lock_holder"
  assert_contains lock_wait "$output" "still waiting after 1s for push check rust-clippy in /elsewhere (pid $lock_holder"
  assert_contains lock_wait "$output" "waited 2s for push check rust-clippy in /elsewhere (pid $lock_holder"
  assert_contains lock_wait "$output" 'running without the lock'
  # One wait per push: later heavy steps run without waiting again.
  [[ "$(grep -c 'is waiting for' <<<"$output")" -eq 1 ]] ||
    fail "a push waited for the lock again after its wait ran out: $output"
  assert_contains lock_wait_holder "$(cat "$PREFLIGHT_LOCK_FILE.holder")" "(pid $lock_holder,"
  output="$(cd "$repo" && CI=true PREFLIGHT_LOCK_WAIT_SECONDS=1 git push -q origin HEAD:refs/heads/locked-ci 2>&1)" ||
    fail "a CI push waited for the workstation lock: $output"
  git -C "$repo" checkout -q -b light-only origin/main
  printf 'note\n' > "$repo/docs/light.md"
  git -C "$repo" add docs/light.md && git -C "$repo" -c commit.gpgsign=false commit -qm 'docs: light'
  output="$(PREFLIGHT_LOCK_WAIT_SECONDS=1 on_workstation git -C "$repo" push -q origin HEAD:refs/heads/light 2>&1)" ||
    fail "a light push waited for the lock: $output"
  assert_not_contains lock_light "$output" 'is waiting for'
  git -C "$repo" checkout -q -
  stop_pids "$lock_holder"
  output="$(on_workstation git -C "$repo" push -q origin HEAD:refs/heads/unlocked 2>&1)" ||
    fail "a heavy push failed once the lock was free: $output"
  assert_contains lock_holder "$(cat "$PREFLIGHT_LOCK_FILE.holder")" 'push check rust-clippy in '

  # Where the workstation has build slots, a heavy step takes a slot and never
  # the lock: a push no longer waits behind one slow push check. The stub
  # offers `build` and runs the command it is given; the lock is held again.
  ( exec 9>>"$PREFLIGHT_LOCK_FILE"; flock 9; exec sleep 120 ) &
  lock_holder=$!
  track_pid "$lock_holder"
  for _ in $(seq 1 600); do flock -n "$PREFLIGHT_LOCK_FILE" true 2>/dev/null || break; sleep 0.1; done
  cp "$TMP/bin/codewire-cpu" "$TMP/codewire-cpu.without-build"
  cat > "$TMP/bin/codewire-cpu" <<EOF
#!/usr/bin/env bash
printf '%s\\n' "\$*" >> "$cpu_log"
case "\${1:-}" in
  build) shift; [ "\${1:-}" != -- ] || shift; CODEWIRE_CPU_SLOT=1 exec "\$@" ;;
  '') echo 'usage: workstation-cpu.sh status | apply | run PID... | build -- COMMAND... | reset' >&2; exit 2 ;;
esac
exit "\${CPU_STUB_EXIT:-0}"
EOF
  : > "$cpu_log"
  output="$(PREFLIGHT_LOCK_WAIT_SECONDS=30 PREFLIGHT_LOCK_REPORT_SECONDS=1 \
    on_workstation git -C "$repo" push -q origin HEAD:refs/heads/slotted 2>&1)" ||
    fail "a heavy push failed with build slots: $output"
  assert_not_contains slot_no_lock "$output" 'is waiting for'
  grep -q '^build -- cargo clippy ' "$cpu_log" ||
    fail "a heavy push step did not run in a build slot: $(cat "$cpu_log")"
  stop_pids "$lock_holder"
  mv "$TMP/codewire-cpu.without-build" "$TMP/bin/codewire-cpu"
else
  printf '[test-pre-push-worktree] note: no flock here; workstation lock cases skipped\n'
fi

# The helper itself: its slice is workstation-cpu.sh's, it does nothing without
# codewire-cpu, and builder containers join the slice only from inside it.
grep -qx 'readonly SLICE=cwvmtest.slice' "$ROOT/scripts/dev/workstation-cpu.sh" ||
  fail 'workstation-cpu.sh no longer names the slice cpu-slice.sh uses'
# Preflight exports CODEWIRE_CPU_SLICE once it has joined the slice, and this
# test runs under preflight, so the probe starts without the caller's value.
slice_probe() { # CGROUP_FILE SHELL_CODE, without CI, from the real helper
  env -u CI -u GITHUB_ACTIONS -u CODEWIRE_CPU_SLICE -u CODEWIRE_CPU_SLOT CPU_SLICE_CGROUP_FILE="$1" \
    bash -c ". '$ROOT/scripts/dev/cpu-slice.sh'; $2" 2>&1
}
: > "$cpu_log"
output="$(PATH=/usr/bin:/bin slice_probe "$TMP/cgroup-outside" 'cpu_slice_enter probe; echo "var=${CODEWIRE_CPU_SLICE:-}"')"
[ "$output" = var= ] || fail "the helper acted without codewire-cpu: $output"
[ ! -s "$cpu_log" ] || fail 'the helper ran a codewire-cpu outside PATH'
output="$(CODEWIRE_CPU_SLICE=inherited PATH=/usr/bin:/bin slice_probe "$TMP/cgroup-outside" 'cpu_slice_enter probe; echo "var=${CODEWIRE_CPU_SLICE:-}"')"
[ "$output" = var= ] || fail "the probe read the caller's CODEWIRE_CPU_SLICE: $output"
output="$(slice_probe "$TMP/cgroup-inside" 'cpu_slice_enter probe; echo "var=${CODEWIRE_CPU_SLICE:-}"')"
[ "$output" = var=cwvmtest.slice ] || fail "inside the slice, the helper did not export it: $output"
args='cpu_slice_docker_args; echo "args=${CPU_SLICE_DOCKER_ARGS[*]-}"'
[ "$(slice_probe "$TMP/cgroup-inside" "$args")" = 'args=--cgroup-parent=cwvmtest.slice' ] ||
  fail 'a builder started inside the slice would leave it'
[ "$(slice_probe "$TMP/cgroup-outside" "$args")" = 'args=' ] ||
  fail 'a builder started outside the slice was given its cgroup parent'
[ "$(CI=true CPU_SLICE_CGROUP_FILE="$TMP/cgroup-inside" bash -c ". '$ROOT/scripts/dev/cpu-slice.sh'; $args")" = 'args=' ] ||
  fail 'a CI builder was given the workstation cgroup parent'
# LOCAL_RUNTIME_CPUS caps each builder container, in CI too (#5602); anything
# but a whole number of cores is ignored.
[ "$(CI=true LOCAL_RUNTIME_CPUS=2 bash -c ". '$ROOT/scripts/dev/cpu-slice.sh'; $args")" = 'args=--cpus 2' ] ||
  fail 'a CI builder was not capped by LOCAL_RUNTIME_CPUS'
[ "$(LOCAL_RUNTIME_CPUS=4 slice_probe "$TMP/cgroup-inside" "$args")" = 'args=--cgroup-parent=cwvmtest.slice --cpus 4' ] ||
  fail 'a builder inside the slice lost its slice or its cap'
for bad in 0 1.5 four -2; do
  [ "$(CI=true LOCAL_RUNTIME_CPUS="$bad" bash -c ". '$ROOT/scripts/dev/cpu-slice.sh'; $args" 2>/dev/null)" = 'args=' ] ||
    fail "a malformed LOCAL_RUNTIME_CPUS ($bad) reached docker"
done
check_docker_run_cpu_slice() { # MIN_COUNT DIR... -> fails if any *.sh has `docker run` without CPU_SLICE_DOCKER_ARGS
  local min_count="$1" dir script count=0 line_no joined start_line line stripped first_docker_line
  shift
  for dir in "$@"; do
    for script in "$dir"/*.sh; do
      [ -f "$script" ] || continue
      line_no=0
      joined=""
      start_line=0
      first_docker_line=0
      while IFS= read -r line || [ -n "$line" ]; do
        line_no=$((line_no + 1))
        if [ -z "$joined" ]; then
          stripped="${line#"${line%%[![:space:]]*}"}"
          case "$stripped" in
            ''|'#'*) continue ;;
          esac
          start_line=$line_no
          joined="$line"
        else
          joined="$joined $line"
        fi
        if [[ "$joined" == *\\ ]]; then
          joined="${joined%\\}"
          continue
        fi
        if [[ "$joined" =~ (^|[[:space:]\;\&\|\(])docker[[:space:]]+run([[:space:]]|$) ]]; then
          count=$((count + 1))
          [ "$first_docker_line" -ne 0 ] || first_docker_line=$start_line
          # shellcheck disable=SC2016 # literal parameter expansion in script source
          case "$joined" in
            *'${CPU_SLICE_DOCKER_ARGS[@]+"${CPU_SLICE_DOCKER_ARGS[@]}"}'*) ;;
            *)
              echo "${script#"$ROOT/"}:$start_line starts a container outside the slice" >&2
              return 1
              ;;
          esac
        fi
        joined=""
      done < "$script"
      if [ "$first_docker_line" -ne 0 ]; then
        if ! grep -qF 'scripts/dev/cpu-slice.sh' "$script" || ! grep -qw 'cpu_slice_docker_args' "$script"; then
          echo "${script#"$ROOT/"}:$first_docker_line uses CPU_SLICE_DOCKER_ARGS without cpu_slice_docker_args" >&2
          return 1
        fi
      fi
    done
  done
  [ "$count" -ge "$min_count" ] || {
    echo "expected at least $min_count docker run invocations across $*, found $count" >&2
    return 1
  }
}
check_docker_run_cpu_slice 8 "$ROOT/scripts/ci/release" "$ROOT/scripts/ci/local" ||
  fail 'a script under scripts/ci/release or scripts/ci/local starts a container outside the slice'
mkdir -p "$TMP/bad-docker-run"
cat > "$TMP/bad-docker-run/escapes.sh" <<'EOF'
#!/usr/bin/env bash
docker run --rm --init alpine true
EOF
bad_out=""
if bad_out="$(check_docker_run_cpu_slice 1 "$TMP/bad-docker-run" 2>&1)"; then
  fail 'check_docker_run_cpu_slice accepted a docker run without CPU_SLICE_DOCKER_ARGS'
fi
case "$bad_out" in
  *'escapes.sh:2 starts a container outside the slice'*) ;;
  *) fail "unexpected refusal from check_docker_run_cpu_slice: $bad_out" ;;
esac
grep -qx '  cpu_slice_enter build-local-runtime' "$ROOT/scripts/ci/release/build-local-runtime.sh" ||
  fail 'build-local-runtime.sh no longer enters the slice'

# A heavy command asks for a build slot where codewire-cpu offers `build`, and
# only there: not from an older install, not from inside a slot, not in CI.
slot_prefix='cpu_slot_prefix; echo "prefix=${CPU_SLOT_PREFIX[*]-}"'
slot_probe() { PATH="$TMP/slot-bin:/usr/bin:/bin" slice_probe "$TMP/cgroup-outside" "${1:-}$slot_prefix"; }
[ "$(slice_probe "$TMP/cgroup-outside" "$slot_prefix")" = 'prefix=' ] ||
  fail 'a codewire-cpu from before `build` was asked for a slot'
mkdir "$TMP/slot-bin"
ln -s "$ROOT/scripts/dev/workstation-cpu.sh" "$TMP/slot-bin/codewire-cpu"
[ "$(slot_probe)" = 'prefix=codewire-cpu build --' ] || fail 'a heavy command would not wait for a build slot'
[ "$(slot_probe 'CODEWIRE_CPU_SLOT=2; ')" = 'prefix=' ] || fail 'a command inside a slot would wait for a second one'
[ "$(CI=true PATH="$TMP/slot-bin:/usr/bin:/bin" bash -c ". '$ROOT/scripts/dev/cpu-slice.sh'; $slot_prefix")" = 'prefix=' ] ||
  fail 'a CI job would wait for a workstation build slot'

# The slots themselves: a job holds one for its command and no longer, a job
# past the last slot waits and names the holders, and a freed slot runs it.
if command -v flock >/dev/null 2>&1; then
  # These cases are about slots, not space: a CI runner's workspace can have
  # less free than the workstation's floor. The disk cases below set their own.
  export CODEWIRE_CPU_DISK_FLOOR_GB=0
  slots="$TMP/build-slots"
  slot_waiter=(env -u CODEWIRE_CPU_SLOT CODEWIRE_CPU_SLOT_DIR="$slots" CODEWIRE_CPU_SLOT_ONLY=1
    "$ROOT/scripts/dev/workstation-cpu.sh" build --)
  build_slot() { "${slot_waiter[@]}" "$@"; }
  in_line() { [ "$(find "$slots/queue" -type f 2>/dev/null | wc -l)" -eq "$1" ]; }
  until_true() { for _ in $(seq 1 600); do "$@" && return 0; sleep 0.1; done; return 1; } # a hang guard
  # Concurrent holders take slots in arbitrary order, so refill waits must check
  # all three locks, an empty queue and all three holder files before starting waiters.
  all_slots_held() {
    ! flock -n "$slots/1.lock" true &&
      ! flock -n "$slots/2.lock" true &&
      ! flock -n "$slots/3.lock" true &&
      in_line 0 &&
      [ "$(cat "$slots"/[123].holder 2>/dev/null | grep -c 'sleep 300')" -eq 3 ]
  }
  all_slots_free() {
    flock -n "$slots/1.lock" true &&
      flock -n "$slots/2.lock" true &&
      flock -n "$slots/3.lock" true
  }
  slot_survivors() { # SLOT_DIR -> prints "PID CMD" for any live process using SLOT_DIR
    local dir="$1" path pid cmd
    [ -d /proc ] || return 0
    while IFS= read -r path; do
      pid="${path#/proc/}"
      pid="${pid%/environ}"
      [ "$pid" != "$$" ] || continue
      cmd="$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true)"
      printf '%s %s\n' "$pid" "$cmd"
    done < <(env -u CODEWIRE_CPU_SLOT_DIR grep -lFzx -- "CODEWIRE_CPU_SLOT_DIR=$dir" /proc/[0-9]*/environ 2>/dev/null || true)
  }
  [ "$(printf 'input\n' | build_slot sh -c 'cat; echo "slot=$CODEWIRE_CPU_SLOT"')" = $'input\nslot=1' ] ||
    fail 'a build did not get its input and the first free slot'
  status=0
  build_slot sh -c 'exit 7' || status=$?
  [ "$status" -eq 7 ] || fail "a build's exit status was $status, not its command's"
  # A command that has ended before the wrapper looks for it is still waited
  # for. Bash has reaped it by then, so no process answers; the wrapper once
  # took that for "nothing to wait for" and reported 0 for a failing command
  # (main's Policy verification on 2026-11-15, under load). The slow `kill`
  # makes that order certain here.
  printf 'kill() { sleep 0.3; builtin kill "$@"; }\n' >"$TMP/slow-kill.bash"
  status=0
  BASH_ENV="$TMP/slow-kill.bash" build_slot sh -c 'exit 7' || status=$?
  [ "$status" -eq 7 ] || fail "a build that ended at once exited $status, not with its command's status"
  ignored="$(build_slot awk '/^SigIgn:/ {print $2}' /proc/self/status)"
  [ "$(( 0x$ignored & 0x6 ))" -eq 0 ] ||
    fail "a build's command ignores SIGINT or SIGQUIT (SigIgn $ignored), so a Ctrl-C would leave its children running"
  build_slot sh -c 'sleep 300 </dev/null >/dev/null 2>&1 & echo "$!" >"$1"' sh "$TMP/detached.pid"
  detached_pid="$(cat "$TMP/detached.pid")"
  track_pid "$detached_pid"
  kill -0 "$detached_pid" 2>/dev/null || fail 'the detached background process did not stay running'
  flock -n "$slots/1.lock" true || fail 'a process the command left behind kept its slot'
  stop_pids "$detached_pid"
  [ "$(CODEWIRE_CPU_SLOT=1 "$ROOT/scripts/dev/workstation-cpu.sh" build -- sh -c 'echo "$CODEWIRE_CPU_SLOT"')" = 1 ] ||
    fail 'a command started inside a slot did not run in it'
  # A signal to a running build goes on to its command, and the build still
  # waits for the command to end and exits with the command's own status, not
  # with the status of the wait the signal cut short.
  "${slot_waiter[@]}" \
    sh -c 'trap "exit 5" TERM; echo ready >"$1"; while :; do sleep 0.1; done' sh "$TMP/signalled-ready" &
  signalled_build=$!
  track_pid "$signalled_build"
  for _ in $(seq 1 300); do [ -s "$TMP/signalled-ready" ] && break; sleep 0.1; done # a hang guard
  [ -s "$TMP/signalled-ready" ] || fail 'the build to be signalled did not start its command'
  kill -TERM "$signalled_build"
  if wait "$signalled_build" 2>/dev/null; then status=0; else status=$?; fi
  untrack_pid "$signalled_build"
  [ "$status" -eq 5 ] || fail "a signalled build exited $status, not with the status its command ended with"
  flock -n "$slots/1.lock" true || fail 'a signalled build kept its slot'
  holders=() # each is the build itself, not a subshell around it, so a signal reaches it
  for _ in 1 2 3; do
    start_slot_holder "$slots"
    holders+=("$REPLY")
  done
  until_true all_slots_held || fail 'three builds did not take the three slots'
  "${slot_waiter[@]}" sh -c 'echo ran' >"$TMP/fourth.out" 2>"$TMP/fourth.err" &
  fourth=$!
  track_pid "$fourth"
  for _ in $(seq 1 600); do # a hang guard, not a time budget
    grep -Eq 'waited [0-9]+s for one of 3 build slots, 1 in line \(1: pid ' "$TMP/fourth.err" 2>/dev/null && break
    sleep 0.1
  done
  # Any number of seconds: on a loaded runner the first report can come at 1s.
  grep -Eq 'waited [0-9]+s for one of 3 build slots, 1 in line \(1: pid ' "$TMP/fourth.err" ||
    fail "a fourth build did not say whom it waits for: $(cat "$TMP/fourth.err")"
  [ ! -s "$TMP/fourth.out" ] || fail 'a fourth build ran beside three'
  stop_pids "${holders[1]}"
  wait "$fourth" || fail 'the waiting build failed once a slot was free'
  untrack_pid "$fourth"
  [ "$(cat "$TMP/fourth.out")" = ran ] || fail 'the waiting build did not run in the freed slot'
  # Waiters are served in arrival order, and --first goes to the head: with
  # two slots still held and the third taken again, a second waiter that
  # arrives later runs after the first, and a --first waiter before both.
  start_slot_holder "$slots"
  holders[1]=$REPLY
  until_true all_slots_held || fail 'the three slots were not all held again'
  : >"$TMP/order"
  "${slot_waiter[@]}" sh -c "echo early >>'$TMP/order'" &
  early=$!
  track_pid "$early"
  for _ in $(seq 1 600); do [ "$(find "$slots/queue" -type f | wc -l)" -eq 1 ] && break; sleep 0.1; done
  "${slot_waiter[@]}" sh -c "echo late >>'$TMP/order'" &
  late=$!
  track_pid "$late"
  for _ in $(seq 1 600); do [ "$(find "$slots/queue" -type f | wc -l)" -eq 2 ] && break; sleep 0.1; done
  env -u CODEWIRE_CPU_SLOT CODEWIRE_CPU_SLOT_DIR="$slots" CODEWIRE_CPU_SLOT_ONLY=1 \
    "$ROOT/scripts/dev/workstation-cpu.sh" build --first -- sh -c "echo first >>'$TMP/order'" &
  urgent=$!
  track_pid "$urgent"
  for _ in $(seq 1 600); do [ "$(find "$slots/queue" -type f | wc -l)" -eq 3 ] && break; sleep 0.1; done
  [ ! -s "$TMP/order" ] || fail "a waiter ran while every slot was held: $(cat "$TMP/order")"
  stop_pids "${holders[1]}"
  wait "$urgent" "$early" "$late" || fail 'a queued build failed'
  untrack_pid "$urgent"
  untrack_pid "$early"
  untrack_pid "$late"
  [ "$(tr '\n' ' ' <"$TMP/order")" = 'first early late ' ] ||
    fail "builds were not served --first, then in arrival order: $(tr '\n' ' ' <"$TMP/order")"
  [ "$(find "$slots/queue" -type f | wc -l)" -eq 0 ] || fail 'a served build left its ticket in the queue'
  # --first is bounded: it takes its place as if it had arrived a set time
  # ago, so it passes only those who have waited less than that. With the
  # time set to nothing it passes nobody: the two already in line run first.
  # The holder is started as a command, not through build_slot: in the
  # background a function is a subshell, and stopping it would leave the build.
  start_slot_holder "$slots"
  holders[1]=$REPLY
  until_true all_slots_held || fail 'the three slots were not all held again'
  : >"$TMP/order"
  "${slot_waiter[@]}" sh -c "echo early >>'$TMP/order'" &
  early=$!
  track_pid "$early"
  for _ in $(seq 1 600); do [ "$(find "$slots/queue" -type f | wc -l)" -eq 1 ] && break; sleep 0.1; done
  "${slot_waiter[@]}" sh -c "echo late >>'$TMP/order'" &
  late=$!
  track_pid "$late"
  for _ in $(seq 1 600); do [ "$(find "$slots/queue" -type f | wc -l)" -eq 2 ] && break; sleep 0.1; done
  env -u CODEWIRE_CPU_SLOT CODEWIRE_CPU_SLOT_DIR="$slots" CODEWIRE_CPU_SLOT_ONLY=1 \
    CODEWIRE_CPU_FIRST_AHEAD_SECONDS=0 \
    "$ROOT/scripts/dev/workstation-cpu.sh" build --first -- sh -c "echo first >>'$TMP/order'" &
  urgent=$!
  track_pid "$urgent"
  for _ in $(seq 1 600); do [ "$(find "$slots/queue" -type f | wc -l)" -eq 3 ] && break; sleep 0.1; done
  [ ! -s "$TMP/order" ] || fail "a waiter ran while every slot was held: $(cat "$TMP/order")"
  stop_pids "${holders[1]}"
  wait "$urgent" "$early" "$late" || fail 'a queued build failed'
  untrack_pid "$urgent"
  untrack_pid "$early"
  untrack_pid "$late"
  [ "$(tr '\n' ' ' <"$TMP/order")" = 'early late first ' ] ||
    fail "a --first build passed builds that had waited longer than its bound: $(tr '\n' ' ' <"$TMP/order")"
  # The bound is a plain number of seconds, at most a day: a word would count
  # as nothing, and a huge number would wrap and sort ahead of everyone.
  for bad in soon -5 1e3 999999 99999999999999999999; do
    if env -u CODEWIRE_CPU_SLOT CODEWIRE_CPU_SLOT_DIR="$slots" CODEWIRE_CPU_SLOT_ONLY=1 \
      CODEWIRE_CPU_FIRST_AHEAD_SECONDS="$bad" \
      "$ROOT/scripts/dev/workstation-cpu.sh" build --first -- true 2>"$TMP/bound.err"; then
      fail "a --first build accepted the bound $bad"
    fi
    grep -Fq "must be a number of seconds, at most 86400: $bad" "$TMP/bound.err" ||
      fail "a refused bound was not named: $(cat "$TMP/bound.err")"
  done
  [ "$(find "$slots/queue" -type f | wc -l)" -eq 0 ] || fail 'a refused --first build left a ticket in the queue'
  [ "$(env -u CODEWIRE_CPU_SLOT CODEWIRE_CPU_SLOT_DIR="$slots" CODEWIRE_CPU_SLOT_ONLY=1 \
    CODEWIRE_CPU_FIRST_AHEAD_SECONDS=0090 "$ROOT/scripts/dev/workstation-cpu.sh" build --first -- echo ok)" = ok ] ||
    fail 'a bound written with leading zeros was refused'
  [ "$(find "$slots/queue" -type f | wc -l)" -eq 0 ] || fail 'a served build left its ticket in the queue'
  # A build or a VM never starts on a nearly full disk (2026-11-15: the disk
  # filled and took 1Password, and with it every push, down). A floor no disk
  # can meet refuses, with status 75, the free space and the remedy, and
  # leaves no ticket; --first is refused the same way. A target directory that
  # doesn't exist yet is measured at its nearest existing parent.
  disk_slot() {
    env -u CODEWIRE_CPU_SLOT CODEWIRE_CPU_SLOT_DIR="$slots" CODEWIRE_CPU_SLOT_ONLY=1 \
      CODEWIRE_CPU_DISK_PATH="$TMP/not-yet/target" "$ROOT/scripts/dev/workstation-cpu.sh" "$@"
  }
  for first in '' --first; do
    status=0
    CODEWIRE_CPU_DISK_FLOOR_GB=9999999 disk_slot build $first -- touch "$TMP/ran-on-full-disk" \
      2>"$TMP/disk.err" || status=$?
    [ "$status" -eq 75 ] || fail "a build ${first:+($first) }below the disk floor exited $status, not 75"
    [ ! -e "$TMP/ran-on-full-disk" ] || fail "a build ${first:+($first) }ran below the disk floor"
    grep -Eq "only [0-9]+ GB free on .* \\(for $TMP\\), below the floor of 9999999 GB; .*cargo clean" "$TMP/disk.err" ||
      fail "a refused build did not say what is free and what to do: $(cat "$TMP/disk.err")"
  done
  [ "$(find "$slots/queue" -type f | wc -l)" -eq 0 ] || fail 'a build refused for disk space left a ticket in the queue'
  [ "$(CODEWIRE_CPU_DISK_FLOOR_GB=0 disk_slot build -- echo ok)" = ok ] || fail 'a build above the disk floor was refused'
  # The floor is a whole number of GB: a word or a sign would switch it off.
  for bad in plenty -1 1.5 99999999; do
    status=0
    CODEWIRE_CPU_DISK_FLOOR_GB="$bad" disk_slot build -- true 2>"$TMP/disk.err" || status=$?
    [ "$status" -eq 2 ] || fail "the disk floor $bad was accepted (status $status)"
    grep -Fq "must be a whole number of GB, at most 7 digits: $bad" "$TMP/disk.err" ||
      fail "a refused disk floor was not named: $(cat "$TMP/disk.err")"
  done
  # run checks once, as the user, before it asks for sudo, so a local VM never
  # starts on a full disk either. The sudo re-run (root, environment stripped)
  # must not check again, and build's own run skips it, having just checked.
  status=0
  CODEWIRE_CPU_DISK_FLOOR_GB=9999999 disk_slot run "$$" 2>"$TMP/disk.err" || status=$?
  if [ "$(id -u)" -ne 0 ]; then
    [ "$status" -eq 75 ] && grep -Fq 'below the floor of 9999999 GB' "$TMP/disk.err" ||
      fail "run below the disk floor was not refused before sudo (status $status): $(cat "$TMP/disk.err")"
  else
    # As root (CI's container) this is the sudo re-run's position: no disk
    # check, straight on to need_root, which wants a sudo caller.
    ! grep -Fq 'below the floor' "$TMP/disk.err" && grep -Fq 'run it as the workstation user' "$TMP/disk.err" ||
      fail "run as root checked the disk floor again (status $status): $(cat "$TMP/disk.err")"
  fi
  grep -Fq '"$0" run --in-build "$$"' "$ROOT/scripts/dev/workstation-cpu.sh" ||
    fail "build's own run no longer skips the second disk check"
  # A head that can never take its turn must not stop every build. A waiter
  # killed outright leaves a ticket, and so does one whose process ID was
  # reused (this test's own ID, with another start time): the next waiter
  # removes both and is served.
  : >"$slots/queue/0000000000000000001-999999999"
  echo 1 >"$slots/queue/0000000000000000002-$$"
  [ "$(build_slot echo served)" = served ] || fail 'a dead waiter'"'"'s ticket blocked the queue'
  [ "$(find "$slots/queue" -type f | wc -l)" -eq 0 ] || fail 'a dead or reused waiter'"'"'s ticket was kept'
  # With every slot held: a waiter told to stop takes its ticket with it; a
  # stopped waiter (Ctrl-Z) is passed over; a waiter whose ticket and queue
  # were cleared away takes a new ticket and is still served.
  # Started as a command, not through a function: in the background a function
  # is a subshell, and a signal sent to it would not reach the build.
  start_slot_holder "$slots"
  holders[1]=$REPLY
  until_true all_slots_held || fail 'the three slots were not all held again'
  # While a waiter's signal traps, or the forwarding trap of a running build,
  # are set it runs no command or process
  # substitution: under bash 5.2 a trap that runs while one is being parsed
  # exits 2 instead of the signal's status (2 of 120 signals, 2026-11-16).
  # Arithmetic $(( )) is no substitution.
  substitutions="$(
    {
      awk '/^build\(\) \{/,/^}/' "$ROOT/scripts/dev/workstation-cpu.sh" |
        awk "/trap 'exit 143' TERM/,/trap - EXIT TERM INT HUP/"
      awk '/^build\(\) \{/,/^}/' "$ROOT/scripts/dev/workstation-cpu.sh" |
        awk "/trap 'signalled=1/,/exit \"\\\$status\"/"
      awk '/^(slot_holders_line|process_start|queue_head)\(\) \{/,/^}/' "$ROOT/scripts/dev/workstation-cpu.sh"
    } | grep -v '^[[:space:]]*#' | sed 's/\$((//g' | grep -E '\$\(|<\(|`' || true
  )"
  [ -z "$substitutions" ] || fail "a waiter with its traps set runs a substitution: $substitutions"
  # Nor may a helper it calls use the name of the waiter's own ticket: its EXIT
  # trap removes "$ticket", and inside the helper that is the helper's variable.
  shadowing="$(awk '/^(slot_holders_line|process_start|queue_head)\(\) \{/,/^}/' "$ROOT/scripts/dev/workstation-cpu.sh" |
    grep -v '^[[:space:]]*#' | grep -E '\bticket\b' || true)"
  [ -z "$shadowing" ] || fail "a helper of the waiter names its own ticket: $shadowing"
  grep -q "trap 'exit 143' TERM" "$ROOT/scripts/dev/workstation-cpu.sh" ||
    fail 'the waiter'"'"'s TERM trap moved; point the substitution check at it'
  # Each signal ends the waiter with that signal's own status. A background
  # command starts with SIGINT ignored, so the waiter is given it back.
  for stop in TERM:143 INT:130 HUP:129; do
    env --default-signal=INT "${slot_waiter[@]}" true &
    quitter=$!
    track_pid "$quitter"
    until_true in_line 1 || fail 'a waiter took no ticket'
    kill "-${stop%%:*}" "$quitter"
    if wait "$quitter" 2>/dev/null; then stopped_with=0; else stopped_with=$?; fi
    untrack_pid "$quitter"
    [ "$stopped_with" -eq "${stop##*:}" ] ||
      fail "a waiter stopped by ${stop%%:*} exited $stopped_with, not ${stop##*:}"
    until_true in_line 0 || fail "a waiter stopped by ${stop%%:*} left its ticket or its draft in the line"
  done
  "${slot_waiter[@]}" true &
  stopped=$!
  track_pid "$stopped"
  until_true in_line 1 || fail 'the waiter to be stopped took no ticket'
  kill -STOP "$stopped"
  "${slot_waiter[@]}" sh -c "echo behind >'$TMP/behind'" &
  behind=$!
  track_pid "$behind"
  until_true in_line 2 || fail 'the waiter behind the stopped one took no ticket'
  rm -rf "$slots/queue"
  until_true in_line 1 || fail 'a waiter whose ticket was cleared away took no new one'
  stop_pids "${holders[1]}"
  wait "$behind" || fail 'the waiter behind a stopped head failed'
  untrack_pid "$behind"
  [ "$(cat "$TMP/behind")" = behind ] || fail 'a stopped head blocked the waiter behind it'
  kill -CONT "$stopped"
  wait "$stopped" || fail 'a continued waiter was not served'
  untrack_pid "$stopped"
  # A waiter whose queue is cleared again between writing its ticket's draft
  # and moving it into place keeps waiting and is served (#6531): this mv
  # removes the queue first, once.
  mkdir -p "$TMP/race-bin"
  cat >"$TMP/race-bin/mv" <<RACE
#!/bin/sh
if [ ! -e '$TMP/race-fired' ]; then : >'$TMP/race-fired'; rm -rf '$slots/queue'; fi
exec env PATH=/usr/bin:/bin mv "\$@"
RACE
  chmod +x "$TMP/race-bin/mv"
  start_slot_holder "$slots"
  holders[1]=$REPLY
  until_true all_slots_held || fail 'the three slots were not all held again'
  env PATH="$TMP/race-bin:$PATH" "${slot_waiter[@]}" sh -c "echo raced >'$TMP/raced'" &
  raced=$!
  track_pid "$raced"
  until_true test -e "$TMP/race-fired" || fail 'the racing mv never ran'
  until_true in_line 1 || fail 'a waiter whose queue went between its draft and its mv took no ticket'
  kill -0 "$raced" 2>/dev/null || fail 'a waiter whose queue went between its draft and its mv exited'
  stop_pids "${holders[1]}"
  wait "$raced" || fail 'a waiter whose queue went between its draft and its mv was not served'
  untrack_pid "$raced"
  [ "$(cat "$TMP/raced")" = raced ] || fail 'the raced waiter did not run its build'
  in_line 0 || fail 'a served waiter left its ticket in the line'
  stop_pids "${holders[0]}" "${holders[2]}"
  until_true all_slots_free || fail 'a stopped build kept its slot'
  grep -Eq "^[0-9T:Z-]+	[123]	[0-9]+	[0-9]+	0	.*	sh -c echo ran\$" "$slots/times.tsv" ||
    fail "the waiting build's wait and run time were not logged: $(cat "$slots/times.tsv")"
  # Neither a passing run nor one cut short by failure or INT/TERM may leave
  # build-slot holders or detached background commands running (#6534).
  [ "${#bg_pids[@]}" -eq 0 ] || fail "passing build-slot cases left tracked background PIDs: ${bg_pids[*]}"
  survivors="$(slot_survivors "$slots")"
  [ -z "$survivors" ] || fail "passing build-slot cases left processes running: $survivors"
  trap_slots_file="$TMP/trap-fail.slots"
  if PREFLIGHT_TEST_TRAP_MODE=fail PREFLIGHT_TEST_TRAP_SLOTS_FILE="$trap_slots_file" \
    bash "$0" >/dev/null 2>&1; then
    fail 'intentional build-slot failure unexpectedly passed'
  fi
  [ -s "$trap_slots_file" ] || fail 'intentional build-slot failure never reached the held slots'
  trap_slots_dir="$(cat "$trap_slots_file")"
  [ ! -e "$trap_slots_dir" ] || fail "a failed run left its temporary slot directory behind: $trap_slots_dir"
  survivors="$(slot_survivors "$trap_slots_dir")"
  [ -z "$survivors" ] || fail "a failed run left build-slot processes running: $survivors"
  for sig in TERM INT; do
    trap_slots_file="$TMP/trap-${sig}.slots"
    env --default-signal=INT PREFLIGHT_TEST_TRAP_MODE=signal PREFLIGHT_TEST_TRAP_SLOTS_FILE="$trap_slots_file" \
      bash "$0" >/dev/null 2>&1 &
    sig_child=$!
    track_pid "$sig_child"
    until_true test -s "$trap_slots_file" || fail "the $sig trap case never reached the held slots"
    kill "-$sig" "$sig_child"
    if wait "$sig_child" 2>/dev/null; then sig_status=0; else sig_status=$?; fi
    untrack_pid "$sig_child"
    expected_sig_status=$([ "$sig" = INT ] && echo 130 || echo 143)
    [ "$sig_status" -eq "$expected_sig_status" ] ||
      fail "a run stopped by $sig exited $sig_status, not $expected_sig_status"
    trap_slots_dir="$(cat "$trap_slots_file")"
    [ ! -e "$trap_slots_dir" ] || fail "a run stopped by $sig left its temporary slot directory behind: $trap_slots_dir"
    survivors="$(slot_survivors "$trap_slots_dir")"
    [ -z "$survivors" ] || fail "a run stopped by $sig left build-slot processes running: $survivors"
  done
else
  printf '[test-pre-push-worktree] note: no flock here; build slot cases skipped\n'
fi
printf '[test-pre-push-worktree] hook and preflight cases passed\n'

# ---------------------------------------------------------------------------
# The real environment precheck, in a copy with synthetic tools. Each case is
# a workstation failure that previously surfaced only inside a late family.
environment_tree="$TMP/environment"
mkdir -p "$environment_tree/scripts/dev" "$environment_tree/scripts/ci/verify" \
  "$environment_tree/bin"
install -m 755 "$ROOT/scripts/dev/preflight-environment.sh" \
  "$environment_tree/scripts/dev/preflight-environment.sh"
install -m 644 "$ROOT/scripts/ci/verify/playwright-browser-runtime.sh" \
  "$environment_tree/scripts/ci/verify/playwright-browser-runtime.sh"
install -m 755 "$ROOT/scripts/ci/verify/check-darwin-cross.sh" \
  "$environment_tree/scripts/ci/verify/check-darwin-cross.sh"
install -m 755 "$ROOT/scripts/ci/install-pinned-playwright-chromium.sh" \
  "$environment_tree/scripts/ci/install-pinned-playwright-chromium.sh"
install -m 644 "$ROOT/rust-toolchain.toml" "$environment_tree/rust-toolchain.toml"
pinned_rust="$(sed -nE 's/^channel = "([^"]+)"/\1/p' "$ROOT/rust-toolchain.toml")"
pinned_chromium="$(sed -n "s/^readonly chromium_version='\([^']*\)'/\1/p" \
  "$ROOT/scripts/ci/install-pinned-playwright-chromium.sh")"
cat > "$environment_tree/bin/rustc" <<'EOF'
#!/usr/bin/env bash
printf 'rustc %s (fixture)\n' "${FIXTURE_RUST_VERSION:?}"
EOF
cat > "$environment_tree/bin/cargo" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  --version) printf 'cargo %s (fixture)\n' "${FIXTURE_RUST_VERSION:?}" ;;
  fmt|clippy) [ "${FIXTURE_NO_COMPONENTS:-0}" != 1 ] ;;
esac
EOF
cat > "$environment_tree/bin/cargo-zigbuild" <<'EOF'
#!/usr/bin/env bash
printf 'cargo-zigbuild %s\n' "${FIXTURE_ZIGBUILD_VERSION:?}"
EOF
cat > "$environment_tree/bin/zig" <<'EOF'
#!/usr/bin/env bash
printf '0.15.2\n'
EOF
cat > "$environment_tree/bin/chromium-fixture" <<'EOF'
#!/usr/bin/env bash
printf 'Chromium %s\n' "${FIXTURE_CHROMIUM_VERSION:?}"
EOF
chmod +x "$environment_tree"/bin/*
# A passing environment needs a short executable TMPDIR outside /run and
# .claude; this fixture's own directory is usually too long.
environment_ok_tmp=""
for short_root in /var/tmp "${HOME:-}/.cache" "$ORIGINAL_TMPDIR"; do
  [ -n "$short_root" ] && [ -d "$short_root" ] && [ -w "$short_root" ] || continue
  candidate="$(mktemp -d "$short_root/pe.XXXXXX" 2>/dev/null)" || continue
  case "$(cd "$candidate" && pwd -P)/" in
    /run/*|*/.claude/*) rm -rf -- "$candidate"; continue ;;
  esac
  if [ "${#candidate}" -le 34 ] && printf '#!/bin/sh\nexit 0\n' >"$candidate/x" \
      && chmod 0700 "$candidate/x" && "$candidate/x"; then
    rm -f -- "$candidate/x"
    environment_ok_tmp="$candidate"
    break
  fi
  rm -rf -- "$candidate"
done

run_environment() {
  env -u RUSTUP_TOOLCHAIN -u PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH \
    PATH="$environment_tree/bin:$PATH" TMPDIR="$environment_ok_tmp" \
    FIXTURE_RUST_VERSION="$pinned_rust" FIXTURE_ZIGBUILD_VERSION=0.23.0 \
    FIXTURE_CHROMIUM_VERSION="$pinned_chromium" \
    "$@"
}

assert_environment_fails() {
  local name="$1" expected="$2" output
  shift 2
  if output="$(run_environment "$@" 2>&1)"; then
    fail "environment precheck accepted: $name"
  fi
  assert_contains "environment_$name" "$output" "$expected"
  assert_contains "environment_$name" "$output" 'no family ran'
}

precheck="$environment_tree/scripts/dev/preflight-environment.sh"
if [ -n "$environment_ok_tmp" ]; then
  ok_output="$(run_environment "$precheck" --rust --darwin-cross --node-modules --proto-venv \
    2>&1)" || { printf '%s\n' "$ok_output" >&2; fail 'environment precheck rejected a good environment'; }
  assert_contains environment_ok "$ok_output" "rustc and cargo ${pinned_rust}"
  assert_contains environment_ok "$ok_output" '[preflight-environment] OK'
else
  printf '[test-pre-push-worktree] note: no short executable TMPDIR here; passing-environment cases skipped\n'
  environment_ok_tmp="$TMP/env-long"
  mkdir -p "$environment_ok_tmp"
fi
long_tmp="$TMP/a-temporary-directory-name-longer-than-the-socket-budget"
mkdir -p "$long_tmp"
assert_environment_fails tmp-length 'Unix-socket tests below it need 34 or fewer' \
  env TMPDIR="$long_tmp" "$precheck"

# /tmp is judged by the execution probe, not by its path: accepted where it
# allows executing files, refused as noexec where it does not.
tmp_probe="$(mktemp /tmp/preflight-tmp-probe.XXXXXX)"
printf '#!/bin/sh\nexit 0\n' >"$tmp_probe"
chmod 0700 "$tmp_probe"
tmp_executable=false
if "$tmp_probe" 2>/dev/null; then
  tmp_executable=true
fi
rm -f -- "$tmp_probe"
if [ "$tmp_executable" = true ]; then
  tmp_output="$(run_environment env TMPDIR=/tmp "$precheck" 2>&1)" ||
    { printf '%s\n' "$tmp_output" >&2; fail 'environment precheck refused an executable /tmp'; }
  assert_contains environment_tmp_executable "$tmp_output" '[preflight-environment] OK'
else
  assert_environment_fails tmp-noexec 'TMPDIR=/tmp does not allow executing files (noexec mount)' \
    env TMPDIR=/tmp "$precheck"
fi
mkdir -p "$TMP/home/.claude/jobs"
assert_environment_fails claude-component 'the image-source policy test rejects every path with a .claude component' \
  env TMPDIR="$TMP/home/.claude/jobs" "$precheck"
if [ -d "/run/user/$(id -u)" ] && [ -w "/run/user/$(id -u)" ]; then
  assert_environment_fails run-root 'native mount tests refuse projects inside /run' \
    env TMPDIR="/run/user/$(id -u)" "$precheck"
fi
noexec_dir=""
if [ -w /dev/shm ] && findmnt -no OPTIONS /dev/shm 2>/dev/null | grep -qw noexec; then
  noexec_dir="$(mktemp -d /dev/shm/preflight-noexec.XXXXXX)"
  assert_environment_fails noexec 'does not allow executing files (noexec mount)' \
    env TMPDIR="$noexec_dir" "$precheck"
  rm -rf -- "$noexec_dir"
  noexec_dir=""
else
  printf '[test-pre-push-worktree] note: no writable noexec mount here; noexec probe case skipped\n'
fi
assert_environment_fails rust-version "the pinned toolchain is ${pinned_rust}" \
  env FIXTURE_RUST_VERSION=1.0.0 "$precheck" --rust
assert_environment_fails rustup-override "overrides the pinned ${pinned_rust}" \
  env RUSTUP_TOOLCHAIN=1.0.0 "$precheck" --rust
assert_environment_fails rust-components 'lacks rustfmt or clippy' \
  env FIXTURE_NO_COMPONENTS=1 "$precheck" --rust
if [ "$(uname -s)" = Linux ]; then
  assert_environment_fails zigbuild 'cargo-zigbuild 0.23.0 is required on PATH' \
    env FIXTURE_ZIGBUILD_VERSION=0.22.0 "$precheck" --darwin-cross
fi
# Rust needs are scoped to the selection: no Rust family, no Rust check.
if [ "${#environment_ok_tmp}" -le 34 ]; then
  run_environment env FIXTURE_RUST_VERSION=1.0.0 "$precheck" >/dev/null ||
    fail 'environment precheck checked Rust for a selection without Rust'
fi
assert_environment_fails chromium-version "expected pinned Chromium ${pinned_chromium}" \
  env PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH="$environment_tree/bin/chromium-fixture" \
    FIXTURE_CHROMIUM_VERSION=1.2.3.4 "$precheck" --browser
assert_environment_fails kind-chromium 'the Kind browser gate needs a pre-provisioned pinned Chromium' \
  env PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH="$TMP/absent-chromium" "$precheck" --kind-browser
# Chromium IPC paths need a TMPDIR of 48 characters or fewer, which this
# fixture's own directory may exceed; the precheck reports that too.
browser_status=0
browser_output="$(run_environment env \
  PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH="$environment_tree/bin/chromium-fixture" \
  "$precheck" --browser --kind-browser 2>&1)" || browser_status=$?
assert_not_contains environment_browser "$browser_output" 'expected pinned Chromium'
if [ "$browser_status" -ne 0 ]; then
  assert_contains environment_browser "$browser_output" 'temp root is too long for Chromium IPC paths'
fi
if [ "${#environment_ok_tmp}" -le 34 ]; then
  [ "$browser_status" -eq 0 ] || {
    printf '%s\n' "$browser_output" >&2
    fail 'environment precheck rejected the pinned Chromium'
  }
  assert_contains environment_browser "$browser_output" "pinned Chromium ${pinned_chromium}"
fi
mkdir -p "$TMP/elsewhere/node_modules" "$TMP/elsewhere/venv"
ln -s "$TMP/elsewhere/node_modules" "$environment_tree/node_modules"
ln -s "$TMP/elsewhere/venv" "$environment_tree/.venv-proto"
assert_environment_fails node-modules-link 'node_modules is a symlink' "$precheck" --node-modules
assert_environment_fails proto-venv-link '.venv-proto is a symlink' "$precheck" --proto-venv
if [ "${#environment_ok_tmp}" -le 34 ]; then
  run_environment "$precheck" >/dev/null ||
    fail 'environment precheck checked symlinks no selected family uses'
fi

printf '[test-pre-push-worktree] environment precheck cases passed\n'
