#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly VERIFIER="$ROOT/scripts/ci/verify/run-product-verification.sh"
readonly WORKFLOW="$ROOT/.gitea/workflows/ci.yaml"
readonly CHROMIUM_INSTALLER="$ROOT/scripts/ci/install-pinned-playwright-chromium.sh"
readonly RUST_BASE_DOCKERFILE="$ROOT/deployments/docker/rust-base.Dockerfile"
readonly PROTOC_URL='https://github.com/protocolbuffers/protobuf/releases/download/v35.1/protoc-35.1-linux-x86_64.zip'
readonly PROTOC_CHECKSUM='sha256:6930ebf62bd4ea607b98fff052596c6ee564b9835b4ce172c75a3f53ae9d91b7'

fail() {
  printf 'CI tool download contract: %s\n' "$*" >&2
  exit 1
}

bash -n "$VERIFIER" "$CHROMIUM_INSTALLER"

grep -Fq 'download_ci_tool() {' "$VERIFIER" ||
  fail 'shared pinned-tool downloader is absent'
grep -Fq -- '--retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 20' \
  "$VERIFIER" || fail 'bounded transport retry is absent'
grep -Fq 'download_ci_tool \' "$VERIFIER" ||
  fail 'pinned Kustomize installer bypasses the shared downloader'

checksum='grep "kustomize_${version}_linux_amd64.tar.gz" checksums.txt | sha256sum -c -'
grep -Fq "$checksum" "$VERIFIER" ||
  fail "checksum verification is absent: $checksum"

grep -Fq "installed_version=\"\$(helm version --template '{{.Version}}')\"" "$VERIFIER" ||
  fail 'sealed Helm version assertion is absent'
if grep -Fq 'https://get.helm.sh/' "$VERIFIER"; then
  fail 'Helm must come from the immutable runner image, not job-time network'
fi

if grep -Fq 'playwright install-deps' "$WORKFLOW"; then
  fail 'browser native dependencies must come from the immutable runner image'
fi
grep -Fq 'ldd "$chromium"' "$CHROMIUM_INSTALLER" ||
  fail 'pinned Chromium does not fail closed on missing runner-image libraries'

for dockerfile in \
  deployments/docker/services.Dockerfile \
  deployments/docker/mesh.Dockerfile \
  deployments/docker/daemon.Dockerfile \
  deployments/docker/derp.Dockerfile; do
  if grep -Eq '\b(apt-get|apt)\b' "$ROOT/$dockerfile"; then
    fail "$dockerfile must not install operating-system packages at build time"
  fi
  grep -Fq 'FROM codewire-rust-base AS ' "$ROOT/$dockerfile" ||
    fail "$dockerfile does not consume the shared reviewed build-tool image"
done

grep -Fq "ADD --checksum=$PROTOC_CHECKSUM" "$RUST_BASE_DOCKERFILE" ||
  fail 'shared Rust build base does not checksum-pin protoc'
grep -Fq "$PROTOC_URL" "$RUST_BASE_DOCKERFILE" ||
  fail 'shared Rust build base does not use the reviewed protoc origin'

# All active host installers must use the bounded, checksum-verifying path.
# Join shell continuations so the URL, pin and destination form one command.
protoc_downloads_are_pinned() {
  local commands command
  commands="$(awk '
    sub(/\\[[:space:]]*$/, "") { command = command $0; next }
    { print command $0; command = "" }
    END { if (command != "") print command }
  ' "$1" | grep -F "$PROTOC_URL")" || return 1
  while IFS= read -r command; do
    grep -Eq 'scripts/ci/release/fetch-pinned[.]sh"?[[:space:]]' <<<"$command" || return 1
    grep -Fq "${PROTOC_CHECKSUM#sha256:} /tmp/protoc.zip" <<<"$command" || return 1
  done <<<"$commands"
}

for installer in "$WORKFLOW" "$VERIFIER"; do
  protoc_downloads_are_pinned "$installer" ||
    fail "$installer bypasses the bounded, checksum-pinned protoc downloader"
done

# Reject the old one-shot curl even when its URL and separate hash are right.
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
printf 'curl -fsSL -o /tmp/protoc.zip %s\necho "%s /tmp/protoc.zip" | sha256sum -c -\n' \
  "$PROTOC_URL" "${PROTOC_CHECKSUM#sha256:}" >"$work/one-shot.sh"
if protoc_downloads_are_pinned "$work/one-shot.sh"; then
  fail 'the old one-shot protoc download was accepted'
fi

# Every host job compiling the shared bridge needs debug_redact support, not
# only the release and guest-probe jobs. Image builds already pin this compiler.
for job in database services-control services-runtime kind-smokes; do
  block="$(awk -v job="$job" '
    $0 == "  " job ":" { selected=1; next }
    selected && /^  [a-z][a-z-]*:$/ { exit }
    selected { print }
  ' "$WORKFLOW")"
  grep -Fq 'name: Install pinned protoc for Rust compilation' <<<"$block" ||
    fail "$job does not prepare the shared bridge compiler"
  grep -Fq "$PROTOC_URL" <<<"$block" || fail "$job uses a different protoc source"
  grep -Fq "${PROTOC_CHECKSUM#sha256:} /tmp/protoc.zip" <<<"$block" ||
    fail "$job does not verify the protoc archive"
  grep -Fq '"$HOME/.proto-tools/protoc/bin" >> "$GITHUB_PATH"' <<<"$block" ||
    fail "$job does not select the pinned protoc for host Cargo builds"
done
edge_kind_block="$(awk '
  $0 == "  edge-kind:" { selected=1; next }
  selected && /^  [a-z][a-z-]*:$/ { exit }
  selected { print }
' "$WORKFLOW")"
if grep -Fq 'name: Install pinned protoc for Rust compilation' <<<"$edge_kind_block"; then
  fail 'Kind consumer still installs the compiler used only by the smoke producer'
fi
grep -Fq 'ADD --checksum=sha256:67c4a96dd237c1f518f6b36083f270f9976d516f1e57fce891755ea782e50006' \
  "$RUST_BASE_DOCKERFILE" || fail 'shared Rust build base does not checksum-pin sccache'

# Verify install-pinned-playwright-chromium.sh behavioral contract: atomic
# .partial downloads, bounded retries (including curl exit 23 write errors),
# cleanup on failure, and disk/error diagnostics.
mkdir -p "$ROOT/.tmp"
chromium_work="$(mktemp -d "$ROOT/.tmp/chromium-download-test.XXXXXX")"
trap 'rm -rf -- "$work" "$chromium_work"' EXIT
mkdir -p "$chromium_work/bin" "$chromium_work/repo/scripts/ci" "$chromium_work/payload/chrome-linux64"
printf '#!/bin/sh\necho "Google Chrome for Testing 145.0.7632.6"\n' \
  >"$chromium_work/payload/chrome-linux64/chrome"
chmod +x "$chromium_work/payload/chrome-linux64/chrome"
(cd "$chromium_work/payload" && zip -q -r "$chromium_work/chrome-linux64.zip" chrome-linux64)
chromium_fixture_sha="$(sha256sum "$chromium_work/chrome-linux64.zip" | cut -c1-64)"
sed "s/^readonly chromium_sha256='[0-9a-f]\\{64\\}'/readonly chromium_sha256='${chromium_fixture_sha}'/" \
  "$CHROMIUM_INSTALLER" >"$chromium_work/repo/scripts/ci/install-pinned-playwright-chromium.sh"
chmod +x "$chromium_work/repo/scripts/ci/install-pinned-playwright-chromium.sh"

cat >"$chromium_work/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${FAKE_CURL_CALLS:?}"
call="$(wc -l <"$FAKE_CURL_CALLS")"
entry="$(sed -n "${call}p" "${FAKE_CURL_PLAN:?}")"
status="${entry%%:*}" code="${entry#*:}"
output=''
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --output) output="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ "$status" == 0 ]]; then
  cp "${FAKE_CURL_ARCHIVE:?}" "$output"
else
  printf 'partial-bytes' >"$output"
  echo "curl: ($status) Failure writing output to destination" >&2
fi
printf '%s' "$code"
exit "$status"
EOF
cat >"$chromium_work/bin/ldd" <<'EOF'
#!/usr/bin/env bash
printf '\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f0000000000)\n'
EOF
chmod +x "$chromium_work/bin/curl" "$chromium_work/bin/ldd"

run_chromium_case() {
  local name="$1"
  shift
  printf '%s\n' "$@" >"$chromium_work/$name.plan"
  : >"$chromium_work/$name.calls"
  rm -rf "$chromium_work/repo/.tmp"
  chromium_status=0
  chromium_out="$(
    PATH="$chromium_work/bin:$PATH" \
    FAKE_CURL_PLAN="$chromium_work/$name.plan" \
    FAKE_CURL_CALLS="$chromium_work/$name.calls" \
    FAKE_CURL_ARCHIVE="${FAKE_CURL_ARCHIVE_OVERRIDE:-$chromium_work/chrome-linux64.zip}" \
    CODEWIRE_CHROMIUM_RETRY_DELAY_SECONDS=0 \
    CODEWIRE_CHROMIUM_DOWNLOAD_ATTEMPTS="${ATTEMPTS_OVERRIDE:-5}" \
    "$chromium_work/repo/scripts/ci/install-pinned-playwright-chromium.sh" \
      2>"$chromium_work/$name.err"
  )" || chromium_status=$?
}

# 1. Transient curl(23) write error + timeout + 503 recovers atomically.
run_chromium_case recover 23:000 28:000 22:503 0:200
[[ "$chromium_status" == 0 ]] ||
  fail "Chromium installer did not recover from curl(23)/transient failures: $(cat "$chromium_work/recover.err")"
[[ "$(wc -l <"$chromium_work/recover.calls")" == 4 ]] ||
  fail 'Chromium installer did not perform expected 4 attempts'
[[ -x "$chromium_out" && "$chromium_out" == "$chromium_work/repo/.tmp/playwright-chromium."*/chrome-linux64/chrome ]] ||
  fail "Chromium installer returned unexpected path: $chromium_out"
[[ -f "${chromium_out%/chrome-linux64/chrome}/chrome-linux64.zip" ]] ||
  fail 'Chromium installer did not publish atomic verified archive'
[[ ! -e "${chromium_out%/chrome-linux64/chrome}/chrome-linux64.zip.partial" ]] ||
  fail 'Chromium installer left .partial file behind after success'
grep -qF '[chromium-download] diagnostics context=attempt-1-write-error' "$chromium_work/recover.err" ||
  fail 'Chromium installer did not log diagnostics on curl(23)'
grep -qF '[chromium-download] df-k:' "$chromium_work/recover.err" ||
  fail 'Chromium installer did not log filesystem capacity diagnostics'
grep -qF -- '--output ' "$chromium_work/recover.calls" ||
  fail 'Chromium installer did not pass --output'
grep -qF '.partial' "$chromium_work/recover.calls" ||
  fail 'Chromium installer did not download into a .partial file'

# 2. Persistent curl(23) exhausts retries, logs diagnostics, and cleans up .tmp.
ATTEMPTS_OVERRIDE=3 run_chromium_case exhausted 23:000 23:000 23:000 0:200
[[ "$chromium_status" == 23 ]] ||
  fail "exhausted curl(23) returned $chromium_status instead of 23"
[[ "$(wc -l <"$chromium_work/exhausted.calls")" == 3 ]] ||
  fail 'exhausted curl(23) did not respect attempt bound'
grep -qF '[chromium-download] class=download-exhausted' "$chromium_work/exhausted.err" ||
  fail 'exhausted curl(23) missing exhaustion marker'
grep -qF 'context=exhausted' "$chromium_work/exhausted.err" ||
  fail 'exhausted curl(23) missing storage diagnostics'
[[ -z "$(find "$chromium_work/repo/.tmp" -mindepth 1 -print -quit 2>/dev/null)" ]] ||
  fail 'exhausted curl(23) leaked temporary install directory'

# 3. Non-retryable HTTP 404 fails immediately and cleans up .tmp.
run_chromium_case missing 22:404 0:200
[[ "$chromium_status" == 22 ]] && [[ "$(wc -l <"$chromium_work/missing.calls")" == 1 ]] ||
  fail 'HTTP 404 was retried or returned wrong exit code'
[[ -z "$(find "$chromium_work/repo/.tmp" -mindepth 1 -print -quit 2>/dev/null)" ]] ||
  fail 'HTTP 404 leaked temporary install directory'

# 4. SHA-256 mismatch fails immediately without retrying and leaves no archive.
printf 'corrupted-bytes' >"$chromium_work/bad.zip"
FAKE_CURL_ARCHIVE_OVERRIDE="$chromium_work/bad.zip" run_chromium_case mismatch 0:200 0:200
[[ "$chromium_status" == 1 ]] && [[ "$(wc -l <"$chromium_work/mismatch.calls")" == 1 ]] ||
  fail 'SHA-256 mismatch was retried or accepted'
grep -qF 'SHA-256 mismatch' "$chromium_work/mismatch.err" ||
  fail 'SHA-256 mismatch did not report diagnostic'
[[ -z "$(find "$chromium_work/repo/.tmp" -mindepth 1 -print -quit 2>/dev/null)" ]] ||
  fail 'SHA-256 mismatch leaked temporary install directory'

# 5. Pre-existing CODEWIRE_CHROMIUM_ARCHIVE bypasses curl and preserves caller archive.
rm -rf "$chromium_work/repo/.tmp"
: >"$chromium_work/archive.calls"
archive_out="$(
  PATH="$chromium_work/bin:$PATH" \
  FAKE_CURL_PLAN="$chromium_work/recover.plan" \
  FAKE_CURL_CALLS="$chromium_work/archive.calls" \
  CODEWIRE_CHROMIUM_ARCHIVE="$chromium_work/chrome-linux64.zip" \
  "$chromium_work/repo/scripts/ci/install-pinned-playwright-chromium.sh"
)"
[[ -x "$archive_out" && -f "$chromium_work/chrome-linux64.zip" ]] ||
  fail 'CODEWIRE_CHROMIUM_ARCHIVE path failed or removed caller archive'
[[ "$(wc -l <"$chromium_work/archive.calls")" == 0 ]] ||
  fail 'CODEWIRE_CHROMIUM_ARCHIVE still invoked curl'

printf 'CI tool download contract: OK\n'
