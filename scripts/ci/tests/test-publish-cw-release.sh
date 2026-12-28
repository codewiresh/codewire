#!/usr/bin/env bash
# shellcheck disable=SC2016 # The injected curl function expands in the fixture process.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PUBLISH_SOURCE="$ROOT/scripts/ci/release/publish-cw-release.sh"
mkdir -p "$ROOT/.tmp"
TMP="$(mktemp -d "$ROOT/.tmp/publish-cw-release.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

expected_object='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
expected_target='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
mkdir "$TMP/assets" "$TMP/bin"
printf 'fixture release asset\n' >"$TMP/assets/cw-v9.9.9-x86_64-unknown-linux-musl"
printf 'ghs_fixture.github-installation~token+0123\n' >"$TMP/github-token"
chmod 0600 "$TMP/github-token"

cat >"$TMP/bin/mirror-canonical-tag" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "$#" -eq 3 ]]
[[ "$1" == origin ]]
[[ "$2" == https://github.com/codewiresh/codewire.git ]]
[[ "$3" == refs/tags/v9.9.9 ]]
[[ "${GIT_CONFIG_NOSYSTEM:-}" == 1 ]]
[[ -f "${GIT_CONFIG_GLOBAL:?}" ]]
[[ "$(stat -c '%a' "$GIT_CONFIG_GLOBAL")" == 600 ]]
grep -Fq '[http "https://github.com/"]' "$GIT_CONFIG_GLOBAL"
grep -Fq 'extraHeader = Authorization: Basic ' "$GIT_CONFIG_GLOBAL"
printf '%s\n' "$*" >"${FIXTURE_MIRROR_LOG:?}"
SH
chmod +x "$TMP/bin/mirror-canonical-tag"

cat >"$TMP/bin/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
output=''
url=''
method=GET
data=''
[ -z "${FIXTURE_CURL_ARG_LOG:-}" ] || printf '%q ' "$@" >>"$FIXTURE_CURL_ARG_LOG"
[ -z "${FIXTURE_CURL_ARG_LOG:-}" ] || printf '\n' >>"$FIXTURE_CURL_ARG_LOG"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --config)
      [ -f "$2" ]
      [ "$(stat -c '%a' -- "$2")" = 600 ]
      grep -Fq 'header = "Authorization: Bearer ghs_fixture.github-installation~token+0123"' "$2"
      shift 2
      ;;
    -o)
      output="$2"
      shift 2
      ;;
    -w)
      shift 2
      ;;
    -X)
      method="$2"
      shift 2
      ;;
    --connect-timeout)
      shift 2
      ;;
    --data-binary)
      data="$2"
      shift 2
      ;;
    -H|-F)
      shift 2
      ;;
    -*)
      shift
      ;;
    *)
      url="$1"
      shift
      ;;
  esac
done
[ -n "$url" ]
[ -z "${FIXTURE_CURL_LOG:-}" ] || printf '%s %s\n' "$method" "$url" >>"$FIXTURE_CURL_LOG"
if [ -n "${FIXTURE_CURL_FAULTS:-}" ] && [ -s "$FIXTURE_CURL_FAULTS" ]; then
  matched_fault=''
  remaining_faults="$(mktemp)"
  while IFS= read -r fault_line; do
    if [ -z "$matched_fault" ]; then
      fault_pattern="${fault_line%%|*}"
      # shellcheck disable=SC2254 # Pattern comes from the test fault queue.
      case "$method $url" in
        $fault_pattern)
          matched_fault="$fault_line"
          continue
          ;;
      esac
    fi
    printf '%s\n' "$fault_line" >>"$remaining_faults"
  done <"$FIXTURE_CURL_FAULTS"
  mv "$remaining_faults" "$FIXTURE_CURL_FAULTS"
  if [ -n "$matched_fault" ]; then
    rest="${matched_fault#*|}"
    fault_rc="${rest%%|*}"
    rest="${rest#*|}"
    fault_http="${rest%%|*}"
    fault_body="${rest#*|}"
    if [ "$fault_rc" != 0 ]; then
      printf '%s\n' "${fault_body:-curl: ($fault_rc) synthetic failure}" >&2
      exit "$fault_rc"
    fi
    if [ -n "$output" ]; then
      printf '%s' "$fault_body" >"$output"
      printf '%s' "$fault_http"
    else
      printf '%s' "$fault_body"
    fi
    exit 0
  fi
fi
# Assets already published: FIXTURE_GITEA_PUBLISHED and FIXTURE_GITHUB_PUBLISHED
# name directories holding them; a published release never deletes one.
listing() { # DIR URL_PREFIX
  local dir="$1" prefix="$2" first=1 f
  printf '['
  if [ -n "$dir" ]; then
    for f in "$dir"/*; do
      [ -f "$f" ] || continue
      [ "$first" -eq 1 ] || printf ','
      first=0
      printf '{"id":"%s","name":"%s","browser_download_url":"%s%s"}' \
        "$(basename "$f")" "$(basename "$f")" "$prefix" "$(basename "$f")"
    done
  fi
  printf ']'
}
status=200
[ "$method" != DELETE ] || { status=500; url=deleted; }
case "$url" in
  */api/v1/repos/codewire/codewire/releases/tags/*)
    if [ -n "${FIXTURE_NO_RELEASE:-}" ]; then
      status=404
      body='{}'
    else
      body='{"id":1}'
    fi
    ;;
  */api/v1/repos/codewire/codewire/releases)
    # A new release: its request is kept for the body checks.
    [ "$method" = POST ]
    cp "${data#@}" "${FIXTURE_CREATED:?}/gitea.json"
    status=201
    body='{"id":1}'
    ;;
  https://api.github.com/repos/codewiresh/codewire/releases)
    [ "$method" = POST ]
    cp "${data#@}" "${FIXTURE_CREATED:?}/github.json"
    status=201
    body='{"id":2}'
    ;;
  */api/v1/repos/codewire/codewire/releases/1/assets)
    body="$(listing "${FIXTURE_GITEA_PUBLISHED:-}" https://git.example.invalid/attachments/)"
    ;;
  https://git.example.invalid/attachments/*)
    cat "${FIXTURE_GITEA_PUBLISHED:?}/${url##*/}" >"$output"
    printf 200
    exit 0
    ;;
  https://api.github.com/repos/codewiresh/codewire/releases/assets/*)
    cat "${FIXTURE_GITHUB_PUBLISHED:?}/${url##*/}" >"$output"
    printf 200
    exit 0
    ;;
  */api/v1/repos/codewire/codewire/releases/1/assets?name=*)
    status=201
    body='{}'
    ;;
  https://api.github.com/repos/codewiresh/codewire/git/ref/tags/*)
    body="{\"object\":{\"type\":\"$FIXTURE_REF_TYPE\",\"sha\":\"$FIXTURE_REF_SHA\"}}"
    ;;
  https://api.github.com/repos/codewiresh/codewire/git/tags/*)
    body="{\"object\":{\"type\":\"$FIXTURE_TARGET_TYPE\",\"sha\":\"$FIXTURE_TARGET_SHA\"}}"
    ;;
  https://api.github.com/repos/codewiresh/codewire/releases/tags/*)
    if [ -n "${FIXTURE_NO_GITHUB_RELEASE:-}" ]; then
      status=404
      body='{}'
    else
      body="{\"id\":2,\"assets\":$(listing "${FIXTURE_GITHUB_PUBLISHED:-}" https://github.com/codewiresh/codewire/releases/download/v9.9.9/)}"
    fi
    ;;
  https://github.com/codewiresh/codewire/releases/download/v9.9.9/*)
    cat "${FIXTURE_GITHUB_PUBLISHED:?}/${url##*/}" >"$output"
    printf 200
    exit 0
    ;;
  https://api.github.com/repos/codewiresh/codewire/releases/2/assets)
    body="$(listing "${FIXTURE_GITHUB_PUBLISHED:-}" '')"
    ;;
  https://uploads.github.com/repos/codewiresh/codewire/releases/2/assets?name=*)
    status=201
    body='{}'
    ;;
  *)
    status=500
    body='{"error":"unexpected fixture URL"}'
    ;;
esac
if [ -n "$output" ]; then
  printf '%s' "$body" >"$output"
  printf '%s' "$status"
else
  printf '%s' "$body"
fi
SH

PUBLISH="$TMP/publish-cw-release.sh"
{
  head -n 1 "$PUBLISH_SOURCE"
  printf '%s\n' 'curl() { bash "$FIXTURE_CURL" "$@"; }'
  tail -n +2 "$PUBLISH_SOURCE"
} >"$PUBLISH"

run_publish() {
  FIXTURE_CURL="$TMP/bin/curl" \
    GITEA_TOKEN=fixture-gitea \
    GITHUB_SERVER_URL=https://git.example.invalid \
    GITHUB_REPOSITORY=codewire/codewire \
    GH_MIRROR_TOKEN_FILE="$TMP/github-token" \
    MIRROR_CANONICAL_TAG_BIN="$TMP/bin/mirror-canonical-tag" \
    FIXTURE_MIRROR_LOG="$TMP/mirror.log" \
    CW_REQUIRE_GITHUB_MIRROR=1 \
    CW_RELEASE_SOURCE_SHA="$expected_target" \
    CW_RELEASE_TAG_OBJECT_SHA="$expected_object" \
    bash "$PUBLISH" v9.9.9 "$TMP/assets"
}

expect_failure() {
  local name="$1"
  local pattern="$2"
  local ref_type="$3"
  local ref_sha="$4"
  local target_type="$5"
  local target_sha="$6"
  local output
  if output="$(
    FIXTURE_REF_TYPE="$ref_type" \
      FIXTURE_REF_SHA="$ref_sha" \
      FIXTURE_TARGET_TYPE="$target_type" \
      FIXTURE_TARGET_SHA="$target_sha" \
      run_publish 2>&1
  )"; then
    printf 'publish release test failed: %s unexpectedly passed\n' "$name" >&2
    exit 1
  fi
  grep -Fq "$pattern" <<<"$output" || {
    printf 'publish release test failed: %s lacked expected error\n%s\n' "$name" "$output" >&2
    exit 1
  }
}

direct_log="$TMP/direct-curl.log"
arg_log="$TMP/curl-args.log"
direct_output="$(
  FIXTURE_REF_TYPE=tag \
  FIXTURE_REF_SHA="$expected_object" \
  FIXTURE_TARGET_TYPE=commit \
  FIXTURE_TARGET_SHA="$expected_target" \
  FIXTURE_CURL_LOG="$direct_log" \
  FIXTURE_CURL_ARG_LOG="$arg_log" \
    run_publish
)"
grep -Fq 'publish-cw-release: Gitea release published' <<<"$direct_output"
grep -Fq 'publish-cw-release: mirroring canonical GitHub tag' <<<"$direct_output"
grep -Fq 'publish-cw-release: GitHub release published' <<<"$direct_output"
grep -Fxq 'origin https://github.com/codewiresh/codewire.git refs/tags/v9.9.9' \
  "$TMP/mirror.log"
grep -Fq 'https://git.example.invalid/api/v1/repos/codewire/codewire/releases/tags/v9.9.9' "$direct_log"
grep -Fq 'https://api.github.com/repos/codewiresh/codewire/releases/tags/v9.9.9' "$direct_log"
if grep -Fq 'ghs_fixture.github-installation~token+0123' "$arg_log"; then
  echo 'publish release test failed: GitHub token reached curl arguments' >&2
  exit 1
fi

# The token only has to be header-safe; a GitHub format change (here a period,
# tilde and plus) must not break publication, but quoting characters must.
for bad in 'ghs_fixture"token0123456789' 'ghs_fixture\\token0123456789' 'ghs_fixture token0123456789' 'short_token'; do
  printf '%s\n' "$bad" >"$TMP/github-token-bad"
  chmod 0600 "$TMP/github-token-bad"
  if bad_output="$(
    FIXTURE_CURL="$TMP/bin/curl" \
      GITEA_TOKEN=fixture-gitea \
      GITHUB_SERVER_URL=https://git.example.invalid \
      GITHUB_REPOSITORY=codewire/codewire \
      GH_MIRROR_TOKEN_FILE="$TMP/github-token-bad" \
      MIRROR_CANONICAL_TAG_BIN="$TMP/bin/mirror-canonical-tag" \
      FIXTURE_MIRROR_LOG="$TMP/mirror.log" \
      CW_REQUIRE_GITHUB_MIRROR=1 \
      CW_RELEASE_SOURCE_SHA="$expected_target" \
      CW_RELEASE_TAG_OBJECT_SHA="$expected_object" \
      bash "$PUBLISH" v9.9.9 "$TMP/assets" 2>&1
  )"; then
    echo 'publish release test failed: a header-unsafe token unexpectedly passed' >&2
    exit 1
  fi
  grep -Fq 'GH_MIRROR_TOKEN_FILE contains a malformed token' <<<"$bad_output"
done

chmod 0644 "$TMP/github-token"
if mode_output="$(
  FIXTURE_CURL="$TMP/bin/curl" \
    GITEA_TOKEN=fixture-gitea \
    GITHUB_SERVER_URL=https://git.example.invalid \
    GITHUB_REPOSITORY=codewire/codewire \
    GH_MIRROR_TOKEN_FILE="$TMP/github-token" \
    MIRROR_CANONICAL_TAG_BIN="$TMP/bin/mirror-canonical-tag" \
    FIXTURE_MIRROR_LOG="$TMP/mirror.log" \
    CW_REQUIRE_GITHUB_MIRROR=1 \
    CW_RELEASE_SOURCE_SHA="$expected_target" \
    CW_RELEASE_TAG_OBJECT_SHA="$expected_object" \
    bash "$PUBLISH" v9.9.9 "$TMP/assets" 2>&1
)"; then
  echo 'publish release test failed: insecure token file mode unexpectedly passed' >&2
  exit 1
fi
grep -Fq 'GH_MIRROR_TOKEN_FILE must have mode 0400 or 0600' <<<"$mode_output"
chmod 0600 "$TMP/github-token"

ln -s "$TMP/github-token" "$TMP/github-token-link"
if symlink_output="$(
  FIXTURE_CURL="$TMP/bin/curl" \
    GITEA_TOKEN=fixture-gitea \
    GITHUB_SERVER_URL=https://git.example.invalid \
    GITHUB_REPOSITORY=codewire/codewire \
    GH_MIRROR_TOKEN_FILE="$TMP/github-token-link" \
    MIRROR_CANONICAL_TAG_BIN="$TMP/bin/mirror-canonical-tag" \
    FIXTURE_MIRROR_LOG="$TMP/mirror.log" \
    CW_REQUIRE_GITHUB_MIRROR=1 \
    CW_RELEASE_SOURCE_SHA="$expected_target" \
    CW_RELEASE_TAG_OBJECT_SHA="$expected_object" \
    bash "$PUBLISH" v9.9.9 "$TMP/assets" 2>&1
)"; then
  echo 'publish release test failed: symlink token file unexpectedly passed' >&2
  exit 1
fi
grep -Fq 'GH_MIRROR_TOKEN_FILE must be one nonempty regular file' <<<"$symlink_output"

if required_output="$(
  FIXTURE_CURL="$TMP/bin/curl" \
    GITEA_TOKEN=fixture-gitea \
    GITHUB_SERVER_URL=https://git.example.invalid \
    GITHUB_REPOSITORY=codewire/codewire \
    GH_MIRROR_TOKEN=ignored-legacy-input \
    CW_REQUIRE_GITHUB_MIRROR=1 \
    bash "$PUBLISH" v9.9.9 "$TMP/assets" 2>&1
)"; then
  echo 'publish release test failed: required GitHub mirror unexpectedly passed' >&2
  exit 1
fi
grep -Fq 'GitHub mirror publication requires GH_MIRROR_TOKEN_FILE' \
  <<<"$required_output"

# --- a published asset never changes (#4444) -------------------------------
mkdir "$TMP/same" "$TMP/changed"
cp "$TMP/assets/"* "$TMP/same/"
cp "$TMP/assets/"* "$TMP/changed/"
printf 'a different build\n' >"$TMP/changed/cw-v9.9.9-x86_64-unknown-linux-musl"
publish_case() { # NAME [ENV=VALUE...] -- [ARGS...]: publish with these fixtures.
  local name="$1"
  shift
  local envs=()
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do envs+=("$1"); shift; done
  shift
  : >"$TMP/$name.curl"
  : >"$TMP/$name.args"
  env FIXTURE_CURL="$TMP/bin/curl" GITEA_TOKEN=fixture-gitea \
    GITHUB_SERVER_URL=https://git.example.invalid GITHUB_REPOSITORY=codewire/codewire \
    GH_MIRROR_TOKEN_FILE="$TMP/github-token" MIRROR_CANONICAL_TAG_BIN="$TMP/bin/mirror-canonical-tag" \
    FIXTURE_MIRROR_LOG="$TMP/mirror.log" CW_REQUIRE_GITHUB_MIRROR=1 \
    CW_RELEASE_SOURCE_SHA="$expected_target" CW_RELEASE_TAG_OBJECT_SHA="$expected_object" \
    FIXTURE_REF_TYPE=tag FIXTURE_REF_SHA="$expected_object" \
    FIXTURE_TARGET_TYPE=commit FIXTURE_TARGET_SHA="$expected_target" \
    FIXTURE_CURL_LOG="$TMP/$name.curl" FIXTURE_CURL_ARG_LOG="$TMP/$name.args" "${envs[@]}" \
    bash "$PUBLISH" "$@" >"$TMP/$name.out" 2>&1
}
uploads() { grep -cE '^POST .*assets\?name=' "$TMP/$1.curl" || true; }
# The same bytes already published on both: a retry uploads and deletes nothing.
publish_case retry FIXTURE_GITEA_PUBLISHED="$TMP/same" FIXTURE_GITHUB_PUBLISHED="$TMP/same" -- v9.9.9 "$TMP/assets" ||
  { echo "publish release test failed: an unchanged retry was refused: $(cat "$TMP/retry.out")" >&2; exit 1; }
[ "$(uploads retry)" = 0 ] && ! grep -q '^DELETE' "$TMP/retry.curl" ||
  { echo 'publish release test failed: an unchanged retry replaced an asset' >&2; exit 1; }
grep -Fq 'GitHub asset cw-v9.9.9-x86_64-unknown-linux-musl is already published, unchanged' "$TMP/retry.out"
# Different bytes under a published name stop the run; nothing is replaced.
for host in Gitea GitHub; do
  gitea="$TMP/same" github="$TMP/same"
  [ "$host" = Gitea ] && gitea="$TMP/changed" || github="$TMP/changed"
  if publish_case "changed-$host" FIXTURE_GITEA_PUBLISHED="$gitea" FIXTURE_GITHUB_PUBLISHED="$github" -- v9.9.9 "$TMP/assets"; then
    echo "publish release test failed: a changed $host asset was published" >&2
    exit 1
  fi
  grep -Fq "cw-v9.9.9-x86_64-unknown-linux-musl is already published on the $host release v9.9.9 with different bytes" \
    "$TMP/changed-$host.out" || { echo "publish release test failed: $host change not named: $(cat "$TMP/changed-$host.out")" >&2; exit 1; }
  [ "$(uploads "changed-$host")" = 0 ] && ! grep -q '^DELETE' "$TMP/changed-$host.curl" ||
    { echo "publish release test failed: a changed $host asset was replaced" >&2; exit 1; }
done
# --check-unchanged reads Gitea and the public GitHub release, and publishes nothing.
publish_case check-none FIXTURE_NO_RELEASE=1 FIXTURE_NO_GITHUB_RELEASE=1 -- --check-unchanged v9.9.9 "$TMP/assets" ||
  { echo "publish release test failed: check refused an unpublished release: $(cat "$TMP/check-none.out")" >&2; exit 1; }
publish_case check-same FIXTURE_GITEA_PUBLISHED="$TMP/same" FIXTURE_GITHUB_PUBLISHED="$TMP/same" -- --check-unchanged v9.9.9 "$TMP/assets" ||
  { echo "publish release test failed: check refused an unchanged release: $(cat "$TMP/check-same.out")" >&2; exit 1; }
if publish_case check-changed FIXTURE_GITEA_PUBLISHED="$TMP/changed" -- --check-unchanged v9.9.9 "$TMP/assets"; then
  echo 'publish release test failed: check passed a changed asset' >&2
  exit 1
fi
# A GitHub asset that already differs is caught before anything is written.
if publish_case check-changed-github FIXTURE_GITEA_PUBLISHED="$TMP/same" FIXTURE_GITHUB_PUBLISHED="$TMP/changed" \
    -- --check-unchanged v9.9.9 "$TMP/assets"; then
  echo 'publish release test failed: check passed a changed GitHub asset' >&2
  exit 1
fi
grep -Fq 'is already published on the GitHub release v9.9.9 with different bytes' "$TMP/check-changed-github.out" ||
  { echo "publish release test failed: the GitHub change was not named: $(cat "$TMP/check-changed-github.out")" >&2; exit 1; }
# A release that exists without an asset yet: nothing to compare, nothing uploaded.
mkdir "$TMP/none-yet"
publish_case check-partial FIXTURE_GITEA_PUBLISHED="$TMP/none-yet" FIXTURE_GITHUB_PUBLISHED="$TMP/none-yet" -- --check-unchanged v9.9.9 "$TMP/assets" ||
  { echo "publish release test failed: check refused a release missing an asset: $(cat "$TMP/check-partial.out")" >&2; exit 1; }
for name in check-none check-same check-changed check-changed-github check-partial; do
  ! grep -qE '^(POST|DELETE|PATCH) ' "$TMP/$name.curl" ||
    { echo "publish release test failed: $name wrote: $(cat "$TMP/$name.curl")" >&2; exit 1; }
  ! grep -qE -- '--config|ghs_' "$TMP/$name.args" ||
    { echo "publish release test failed: $name held the GitHub token" >&2; exit 1; }
done
grep -q '^GET https://api.github.com/repos/codewiresh/codewire/releases/tags/v9.9.9$' "$TMP/check-same.curl" ||
  { echo 'publish release test failed: check did not read the public GitHub release' >&2; exit 1; }

# --- a new release's body is its tag's message after the first line --------
git init -q "$TMP/source"
git -C "$TMP/source" -c user.name=fixture -c user.email=fixture@example.invalid \
  commit -q --allow-empty -m source
source_commit="$(git -C "$TMP/source" rev-parse HEAD)"
note='**`cw rm` now asks before removing an environment, and a script must pass `--yes`.**
Scripts that call `cw rm` without `--yes` must add it.'
fake_signature='-----BEGIN PGP SIGNATURE-----

iQIzBAABCgAdFiEEfixture
-----END PGP SIGNATURE-----'
tag_object() { # MESSAGE: an annotated tag object for v9.9.9 in the fixture source
  printf 'object %s\ntype commit\ntag v9.9.9\ntagger fixture <fixture@example.invalid> 1794600000 +0000\n\n%s\n' \
    "$source_commit" "$1" | git -C "$TMP/source" mktag
}
noted_object="$(tag_object "v9.9.9

$note

$fake_signature")"
bare_object="$(tag_object "v9.9.9
$fake_signature")"
created_body() { # NAME HOST: the body the NAME case sent when it created the HOST release
  python3 -c 'import json, sys; sys.stdout.write(json.load(open(sys.argv[1]))["body"])' \
    "$TMP/$1.created/$2.json"
}
new_release_case() { # NAME OBJECT: publish to no release yet, from the fixture source
  mkdir "$TMP/$1.created"
  (cd "$TMP/source" && publish_case "$1" FIXTURE_NO_RELEASE=1 FIXTURE_NO_GITHUB_RELEASE=1 \
    FIXTURE_CREATED="$TMP/$1.created" CW_RELEASE_TAG_OBJECT_SHA="$2" FIXTURE_REF_SHA="$2" \
    -- v9.9.9 "$TMP/assets")
}
new_release_case noted "$noted_object" ||
  { echo "publish release test failed: a noted release was refused: $(cat "$TMP/noted.out")" >&2; exit 1; }
for host in gitea github; do
  [ "$(created_body noted "$host")" = "$note" ] ||
    { echo "publish release test failed: the $host body is not the tag's note: $(created_body noted "$host")" >&2; exit 1; }
done
new_release_case bare "$bare_object" ||
  { echo "publish release test failed: a release without notes was refused: $(cat "$TMP/bare.out")" >&2; exit 1; }
for host in gitea github; do
  [ "$(created_body bare "$host")" = "Rust cw release v9.9.9, built by Gitea from $expected_target." ] ||
    { echo "publish release test failed: the $host body without notes is $(created_body bare "$host")" >&2; exit 1; }
done
# A tag object the checkout lacks stops the run before any release is created.
if new_release_case unreadable cccccccccccccccccccccccccccccccccccccccc; then
  echo 'publish release test failed: an unreadable tag object published a release' >&2
  exit 1
fi
grep -Fq 'cannot read release tag object cccccccccccccccccccccccccccccccccccccccc for v9.9.9' "$TMP/unreadable.out" ||
  { echo "publish release test failed: the unreadable tag was not named: $(cat "$TMP/unreadable.out")" >&2; exit 1; }
! grep -qE '^POST ' "$TMP/unreadable.curl" ||
  { echo "publish release test failed: an unreadable tag object wrote: $(cat "$TMP/unreadable.curl")" >&2; exit 1; }

expect_failure flattened-tag 'is not an annotated tag object' \
  commit "$expected_target" commit "$expected_target"
expect_failure wrong-tag-object 'does not match canonical tag object' \
  tag cccccccccccccccccccccccccccccccccccccccc commit "$expected_target"
expect_failure wrong-tag-target 'does not peel to exact release source' \
  tag "$expected_object" commit dddddddddddddddddddddddddddddddddddddddd

# --- transient DNS/network/5xx retries and 4xx fail-fast (#8928) -----------
assert_no_secrets_leaked() {
  local log_file="$1"
  local label="$2"
  for secret in 'fixture-gitea' 'ghs_fixture.github-installation~token+0123' 'curl.conf'; do
    if grep -Fq "$secret" "$log_file"; then
      printf 'publish release test failed: %s leaked %s\n' "$label" "$secret" >&2
      exit 1
    fi
  done
}

# Transient curl exit 6 (DNS resolution failure) on Gitea lookup recovers
# within the retry bound and never leaks tokens or config paths.
cat >"$TMP/dns-recover.faults" <<'FAULTS'
GET */api/v1/repos/codewire/codewire/releases/tags/v9.9.9|6|000|curl: (6) Could not resolve host: git.example.invalid
GET */api/v1/repos/codewire/codewire/releases/tags/v9.9.9|6|000|curl: (6) Could not resolve host: git.example.invalid
FAULTS
publish_case dns-recover \
  FIXTURE_CURL_FAULTS="$TMP/dns-recover.faults" \
  PUBLISH_CW_RELEASE_RETRY_DELAY_SECONDS=0 \
  -- v9.9.9 "$TMP/assets" ||
  { echo "publish release test failed: transient curl exit 6 did not recover: $(cat "$TMP/dns-recover.out")" >&2; exit 1; }
[ "$(grep -c '^GET https://git.example.invalid/api/v1/repos/codewire/codewire/releases/tags/v9.9.9$' "$TMP/dns-recover.curl")" = 3 ] ||
  { echo "publish release test failed: expected 3 attempts for DNS recovery: $(cat "$TMP/dns-recover.curl")" >&2; exit 1; }
grep -Fq 'transient failure on GET https://git.example.invalid/api/v1/repos/codewire/codewire/releases/tags/v9.9.9 (curl exit 6); retrying in 0s (attempt 2/5)' "$TMP/dns-recover.out" ||
  { echo "publish release test failed: DNS retry log missing: $(cat "$TMP/dns-recover.out")" >&2; exit 1; }
assert_no_secrets_leaked "$TMP/dns-recover.out" 'dns-recover'

# Exhausted transient curl exit 6 fails after the configured attempt bound.
cat >"$TMP/dns-exhausted.faults" <<'FAULTS'
GET */api/v1/repos/codewire/codewire/releases/tags/v9.9.9|6|000|curl: (6) Could not resolve host: git.example.invalid
GET */api/v1/repos/codewire/codewire/releases/tags/v9.9.9|6|000|curl: (6) Could not resolve host: git.example.invalid
GET */api/v1/repos/codewire/codewire/releases/tags/v9.9.9|6|000|curl: (6) Could not resolve host: git.example.invalid
FAULTS
exhausted_rc=0
publish_case dns-exhausted \
  FIXTURE_CURL_FAULTS="$TMP/dns-exhausted.faults" \
  PUBLISH_CW_RELEASE_ATTEMPTS=3 \
  PUBLISH_CW_RELEASE_RETRY_DELAY_SECONDS=0 \
  -- v9.9.9 "$TMP/assets" || exhausted_rc=$?
[ "$exhausted_rc" = 6 ] ||
  { echo "publish release test failed: exhausted curl exit 6 returned $exhausted_rc: $(cat "$TMP/dns-exhausted.out")" >&2; exit 1; }
[ "$(grep -c '^GET https://git.example.invalid/api/v1/repos/codewire/codewire/releases/tags/v9.9.9$' "$TMP/dns-exhausted.curl")" = 3 ] ||
  { echo "publish release test failed: exhausted curl exit 6 did not stop at 3 attempts" >&2; exit 1; }
grep -Fq 'failed after 3 attempts (curl exit 6)' "$TMP/dns-exhausted.out" ||
  { echo "publish release test failed: exhaustion message missing: $(cat "$TMP/dns-exhausted.out")" >&2; exit 1; }
assert_no_secrets_leaked "$TMP/dns-exhausted.out" 'dns-exhausted'

# Transient HTTP 429 and 503 on GitHub API and public check recover.
cat >"$TMP/http-retry.faults" <<'FAULTS'
GET https://api.github.com/repos/codewiresh/codewire/releases/tags/v9.9.9|0|429|{"message":"rate limited"}
GET https://api.github.com/repos/codewiresh/codewire/releases/tags/v9.9.9|0|503|{"message":"unavailable"}
FAULTS
publish_case http-retry \
  FIXTURE_CURL_FAULTS="$TMP/http-retry.faults" \
  PUBLISH_CW_RELEASE_RETRY_DELAY_SECONDS=0 \
  -- v9.9.9 "$TMP/assets" ||
  { echo "publish release test failed: HTTP 429/503 did not recover: $(cat "$TMP/http-retry.out")" >&2; exit 1; }
[ "$(grep -c '^GET https://api.github.com/repos/codewiresh/codewire/releases/tags/v9.9.9$' "$TMP/http-retry.curl")" = 3 ] ||
  { echo "publish release test failed: expected 3 GitHub lookup attempts" >&2; exit 1; }
grep -Fq '(HTTP 429)' "$TMP/http-retry.out" && grep -Fq '(HTTP 503)' "$TMP/http-retry.out" ||
  { echo "publish release test failed: HTTP 429/503 retry logs missing: $(cat "$TMP/http-retry.out")" >&2; exit 1; }
assert_no_secrets_leaked "$TMP/http-retry.out" 'http-retry'

cat >"$TMP/check-retry.faults" <<'FAULTS'
GET https://api.github.com/repos/codewiresh/codewire/releases/tags/v9.9.9|6|000|curl: (6) Could not resolve host: api.github.com
FAULTS
publish_case check-retry \
  FIXTURE_CURL_FAULTS="$TMP/check-retry.faults" \
  FIXTURE_GITEA_PUBLISHED="$TMP/same" \
  FIXTURE_GITHUB_PUBLISHED="$TMP/same" \
  PUBLISH_CW_RELEASE_RETRY_DELAY_SECONDS=0 \
  -- --check-unchanged v9.9.9 "$TMP/assets" ||
  { echo "publish release test failed: --check-unchanged did not recover from curl exit 6: $(cat "$TMP/check-retry.out")" >&2; exit 1; }
[ "$(grep -c '^GET https://api.github.com/repos/codewiresh/codewire/releases/tags/v9.9.9$' "$TMP/check-retry.curl")" = 2 ] ||
  { echo "publish release test failed: --check-unchanged did not retry public GitHub lookup" >&2; exit 1; }

# 4xx auth/validation errors and non-transient curl errors fail fast without retry.
cat >"$TMP/gitea-401.faults" <<'FAULTS'
GET */api/v1/repos/codewire/codewire/releases/tags/v9.9.9|0|401|{"message":"unauthorized"}
FAULTS
if publish_case gitea-401 \
    FIXTURE_CURL_FAULTS="$TMP/gitea-401.faults" \
    PUBLISH_CW_RELEASE_RETRY_DELAY_SECONDS=0 \
    -- v9.9.9 "$TMP/assets"; then
  echo 'publish release test failed: HTTP 401 unexpectedly passed' >&2
  exit 1
fi
[ "$(grep -c '^GET https://git.example.invalid/api/v1/repos/codewire/codewire/releases/tags/v9.9.9$' "$TMP/gitea-401.curl")" = 1 ] ||
  { echo "publish release test failed: HTTP 401 was retried: $(cat "$TMP/gitea-401.curl")" >&2; exit 1; }
grep -Fq 'lookup Gitea release failed with HTTP 401' "$TMP/gitea-401.out" ||
  { echo "publish release test failed: HTTP 401 error missing: $(cat "$TMP/gitea-401.out")" >&2; exit 1; }
assert_no_secrets_leaked "$TMP/gitea-401.out" 'gitea-401'

cat >"$TMP/github-403.faults" <<'FAULTS'
GET https://api.github.com/repos/codewiresh/codewire/releases/tags/v9.9.9|0|403|{"message":"forbidden"}
FAULTS
if publish_case github-403 \
    FIXTURE_CURL_FAULTS="$TMP/github-403.faults" \
    PUBLISH_CW_RELEASE_RETRY_DELAY_SECONDS=0 \
    -- v9.9.9 "$TMP/assets"; then
  echo 'publish release test failed: HTTP 403 unexpectedly passed' >&2
  exit 1
fi
[ "$(grep -c '^GET https://api.github.com/repos/codewiresh/codewire/releases/tags/v9.9.9$' "$TMP/github-403.curl")" = 1 ] ||
  { echo "publish release test failed: HTTP 403 was retried: $(cat "$TMP/github-403.curl")" >&2; exit 1; }
grep -Fq 'lookup GitHub release failed with HTTP 403' "$TMP/github-403.out" ||
  { echo "publish release test failed: HTTP 403 error missing: $(cat "$TMP/github-403.out")" >&2; exit 1; }
assert_no_secrets_leaked "$TMP/github-403.out" 'github-403'

cat >"$TMP/curl-3.faults" <<'FAULTS'
GET */api/v1/repos/codewire/codewire/releases/tags/v9.9.9|3|000|curl: (3) URL rejected
FAULTS
non_transient_rc=0
publish_case curl-3 \
  FIXTURE_CURL_FAULTS="$TMP/curl-3.faults" \
  PUBLISH_CW_RELEASE_RETRY_DELAY_SECONDS=0 \
  -- v9.9.9 "$TMP/assets" || non_transient_rc=$?
[ "$non_transient_rc" = 3 ] ||
  { echo "publish release test failed: non-transient curl exit 3 returned $non_transient_rc" >&2; exit 1; }
[ "$(grep -c '^GET https://git.example.invalid/api/v1/repos/codewire/codewire/releases/tags/v9.9.9$' "$TMP/curl-3.curl")" = 1 ] ||
  { echo "publish release test failed: non-transient curl exit 3 was retried" >&2; exit 1; }

# Idempotent POST recovery: a create or upload that succeeded server-side
# before a transient failure recovers cleanly on 409/422.
cat >"$TMP/create-idempotent.faults" <<'FAULTS'
GET */api/v1/repos/codewire/codewire/releases/tags/v9.9.9|0|404|{}
POST */api/v1/repos/codewire/codewire/releases|0|503|{"message":"bad gateway"}
POST */api/v1/repos/codewire/codewire/releases|0|409|{"message":"already exists"}
FAULTS
(cd "$TMP/source" && publish_case create-idempotent \
  FIXTURE_CURL_FAULTS="$TMP/create-idempotent.faults" \
  CW_RELEASE_TAG_OBJECT_SHA="$bare_object" \
  FIXTURE_REF_SHA="$bare_object" \
  PUBLISH_CW_RELEASE_RETRY_DELAY_SECONDS=0 \
  -- v9.9.9 "$TMP/assets") ||
  { echo "publish release test failed: idempotent Gitea create recovery failed: $(cat "$TMP/create-idempotent.out")" >&2; exit 1; }
[ "$(grep -c '^POST https://git.example.invalid/api/v1/repos/codewire/codewire/releases$' "$TMP/create-idempotent.curl")" = 2 ] ||
  { echo "publish release test failed: expected 2 Gitea create attempts" >&2; exit 1; }

cat >"$TMP/upload-idempotent.faults" <<'FAULTS'
GET https://api.github.com/repos/codewiresh/codewire/releases/2/assets|0|200|[]
POST https://uploads.github.com/repos/codewiresh/codewire/releases/2/assets?name=*|0|422|{"message":"already_exists"}
FAULTS
publish_case upload-idempotent \
  FIXTURE_CURL_FAULTS="$TMP/upload-idempotent.faults" \
  FIXTURE_GITHUB_PUBLISHED="$TMP/same" \
  PUBLISH_CW_RELEASE_RETRY_DELAY_SECONDS=0 \
  -- v9.9.9 "$TMP/assets" ||
  { echo "publish release test failed: idempotent GitHub asset upload recovery failed: $(cat "$TMP/upload-idempotent.out")" >&2; exit 1; }
grep -Fq 'publish-cw-release: GitHub asset cw-v9.9.9-x86_64-unknown-linux-musl is already published, unchanged' "$TMP/upload-idempotent.out" ||
  { echo "publish release test failed: idempotent GitHub asset recovery did not verify unchanged bytes" >&2; exit 1; }

echo 'publish cw release tests passed'
