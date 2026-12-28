#!/usr/bin/env bash
# shellcheck disable=SC2016 # Literal GitHub expression strings are test fixtures.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/ci/tests/fixtures/ci-runners.sh
source "$ROOT/scripts/ci/tests/fixtures/ci-runners.sh"

# This isolated fixture owns the helpers started by its original nested tests.
# The existing kernel owner supplies Linux subreaper admission and initial ECHILD.
fixture_owner_marker='codewire.release-tag-fixture-owner/v1'
fixture_body_argument='--codewire-release-tag-fixture-body-v1'
if [[ ${CW_RELEASE_TAG_FIXTURE_OWNER+x} || ${CW_RELEASE_TAG_FIXTURE_OWNER_PID+x} ||
      ${CW_RELEASE_TAG_FIXTURE_OWNER_ARGC+x} ]]; then
  if [[ ${CW_RELEASE_TAG_FIXTURE_OWNER:-} != "$fixture_owner_marker" ||
        ${CW_RELEASE_TAG_FIXTURE_OWNER_PID:-} != "$PPID" ||
        ${CW_RELEASE_TAG_FIXTURE_OWNER_ARGC:-} != "$#" ||
        ${1:-} != "$fixture_body_argument" ||
        ${BASH_SOURCE[0]} != "$ROOT/scripts/ci/tests/test-verify-release-tag-ref.sh" ]]; then
    echo 'release tag fixture owner marker/argv is invalid' >&2
    exit 1
  fi
  shift
  unset CW_RELEASE_TAG_FIXTURE_OWNER CW_RELEASE_TAG_FIXTURE_OWNER_PID CW_RELEASE_TAG_FIXTURE_OWNER_ARGC
else
  if [[ ${1:-} == "$fixture_body_argument" ]]; then
    echo 'release tag fixture body requires its owning process' >&2
    exit 1
  fi
  exec python3 -I -B - "$ROOT" "$ROOT/scripts/ci/tests/test-verify-release-tag-ref.sh" "$@" <<'PY_OWNER'
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import time

root = Path(sys.argv[1]).resolve(strict=True)
script = root / "scripts/ci/tests/test-verify-release-tag-ref.sh"
if Path(sys.argv[2]).resolve(strict=True) != script:
    raise SystemExit("release tag fixture script identity is wrong")
spec = importlib.util.spec_from_file_location(
    "release_tag_fixture_custody", root / "scripts/ci/verify/build-linux-vmm-kernel.py")
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)
owner.arm_custody()

environment = dict(os.environ)
environment.update({"CW_RELEASE_TAG_FIXTURE_OWNER": "codewire.release-tag-fixture-owner/v1",
                    "CW_RELEASE_TAG_FIXTURE_OWNER_PID": str(os.getpid()),
                    "CW_RELEASE_TAG_FIXTURE_OWNER_ARGC": str(len(sys.argv[3:]) + 1)})
body = subprocess.Popen(["/bin/bash", str(script), "--codewire-release-tag-fixture-body-v1",
                         *sys.argv[3:]], env=environment)
status = body.wait()  # Preserve the original body's direct-child wait and exit.

# Original traps, nested direct waits and Signer.close have all finished.
# Reap only this isolated owner's adopted helpers; no cleanup signals are sent.
deadline = time.monotonic() + 60
try:
    while True:
        if time.monotonic() >= deadline:
            raise RuntimeError("release tag fixture cleanup did not reach ECHILD")
        try:
            reaped, _ = os.waitpid(-1, os.WNOHANG | owner.WALL)
        except ChildProcessError:
            break
        except InterruptedError:
            continue
        if not reaped:
            time.sleep(0.01)
except (OSError, RuntimeError) as error:
    print(str(error), file=sys.stderr)
    raise SystemExit(status if status > 0 else 1)

if status < 0:
    print(f"release tag fixture body terminated by signal {-status}", file=sys.stderr)
if status == 0:
    print("release tag dispatch guard tests: OK", flush=True)
# Preserve normal exits; a signaled child remains an explicit shell-style refusal.
raise SystemExit(status if status >= 0 else 128 - status)
PY_OWNER
fi
unset fixture_owner_marker fixture_body_argument
VERIFY="$ROOT/scripts/ci/release/verify-release-tag-ref.sh"
COMPUTE_TAGS="$ROOT/scripts/ci/images/compute-image-tags.sh"

fixture="$(mktemp -d)"
cleanup() {
  rm -rf "$fixture"
}
trap cleanup EXIT

# Forgejo decides whether a release tag's signature belongs to a key on the
# tagger's account. The synthetic API below answers from the fixture's real tag
# objects; FAKE_TAG_API_MODE selects the response under test.
fake_curl="$fixture/fake-curl"
cat >"$fake_curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$FAKE_CURL_ARGV_LOG"
config='' output='' url=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --config) config="$2"; shift 2 ;;
    --output) output="$2"; shift 2 ;;
    --proto|--connect-timeout|--max-time|--write-out) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
grep -Fqx "header = \"Authorization: token ${FAKE_EXPECTED_TOKEN}\"" "$config" || exit 99
[[ "$url" =~ ^https://(git\.example\.invalid|forgejo\.example\.invalid)/api/v1/repos/codewire/codewire/git/tags/([0-9a-f]{40})$ ]] || exit 98
object="${BASH_REMATCH[2]}"
name="$(git cat-file tag "$object" | awk '$1 == "tag" { print $2; exit }')"
commit="$(git cat-file tag "$object" | awk '$1 == "object" { print $2; exit }')"
signature="$(git cat-file tag "$object" | awk '
    /^-----BEGIN SSH SIGNATURE-----$/ { block = ""; inside = "ssh" }
    /^-----BEGIN PGP SIGNATURE-----$/ { block = ""; inside = "pgp" }
    inside != "" { block = block $0 "\n" }
    inside == "ssh" && /^-----END SSH SIGNATURE-----$/ { last = block; inside = "" }
    inside == "pgp" && /^-----END PGP SIGNATURE-----$/ { last = block; inside = "" }
    END { printf "%s", last }')"
if [[ "${FAKE_TAG_API_MODE:-}" == commit-signature || -z "$signature" ]]; then
  signature=$'-----BEGIN PGP SIGNATURE-----\n\ncommit-signature\n-----END PGP SIGNATURE-----'
fi
record() {
  jq -cn --arg tag "$name" --arg sha "$1" --arg commit "$commit" --argjson verified "$2" \
    --arg signer "${FAKE_TAG_SIGNER-release-guard}" --arg signature "$signature" \
    '{tag: $tag, sha: $sha, object: {type: "commit", sha: $commit},
      verification: {verified: $verified, reason: "", signature: $signature,
        signer: {name: $signer, email: "release-guard@example.invalid", username: ""}}}'
}
case "${FAKE_TAG_API_MODE:-verified}" in
  verified|commit-signature) record "$object" true >"$output"; printf 200 ;;
  no-signer) record "$object" true | jq -c 'del(.verification.signer)' >"$output"; printf 200 ;;
  unverified) record "$object" false >"$output"; printf 200 ;;
  sha-mismatch) record "$(printf '0%.0s' {1..40})" true >"$output"; printf 200 ;;
  malformed) printf 'not json' >"$output"; printf 200 ;;
  not-found) printf '{"message":"not found"}' >"$output"; printf 404 ;;
  server-error) printf '{"message":"boom"}' >"$output"; printf 500 ;;
  transport) exit 7 ;;
  *) exit 97 ;;
esac
SH
chmod 0755 "$fake_curl"
token_canary='forgejo-release-token-canary-7d1f'
export CODEWIRE_RELEASE_TAG_TEST_MODE=1
export CODEWIRE_RELEASE_TAG_CURL="$fake_curl"
export FAKE_CURL_ARGV_LOG="$fixture/curl-argv.log"
export FAKE_EXPECTED_TOKEN="$token_canary"
export GITEA_TOKEN="$token_canary"
export CODEWIRE_RELEASE_TAGGER=release-guard
# Forgejo's server URL is its ROOT_URL, which ends with a slash. The canonical
# server comes from CODEWIRE_SOURCE_URL, never from the job's own server URL.
export GITHUB_SERVER_URL=https://git.example.invalid/
export CODEWIRE_SOURCE_URL=https://git.example.invalid/codewire/codewire.git

git -C "$fixture" init -q
git -C "$fixture" config user.name 'Release Guard Test'
git -C "$fixture" config user.email release-guard@example.invalid
git -C "$fixture" config commit.gpgsign false
# Signature trust comes from Forgejo. The fixture's release tags carry a
# signature block in the tag object, the way git stores a signed tag, without
# a key; host signing defaults stay off so they cannot change them.
git -C "$fixture" config tag.gpgSign false
signed_tag() { # NAME: an annotated tag at HEAD whose object carries a signature block
  printf '%s\n-----BEGIN PGP SIGNATURE-----\n\nsynthetic %s signature\n-----END PGP SIGNATURE-----\n' \
    "$1" "$1" | git -C "$fixture" tag -a -F - --cleanup=verbatim "$1"
}
git -C "$fixture" commit -q --allow-empty -m base
git -C "$fixture" branch -M main
git -C "$fixture" commit -q --allow-empty -m release
source_sha="$(git -C "$fixture" rev-parse HEAD)"
canonical_main_sha="$source_sha"
signed_tag v0.3.359
tag_object_sha="$(git -C "$fixture" rev-parse v0.3.359)"

git -C "$fixture" switch -q -c unmerged HEAD~1
git -C "$fixture" commit -q --allow-empty -m unmerged
unmerged_sha="$(git -C "$fixture" rev-parse HEAD)"
signed_tag v0.3.360
unmerged_tag_object="$(git -C "$fixture" rev-parse v0.3.360)"
git -C "$fixture" switch -q main

signed_tag v0.3.362
git -C "$fixture" tag -a v0.3.361 -m v0.3.361
unsigned_tag_object="$(git -C "$fixture" rev-parse v0.3.361)"
embedded_name_tag_object="$(git -C "$fixture" rev-parse v0.3.362)"
git -C "$fixture" update-ref refs/tags/v0.3.363 "$embedded_name_tag_object"

run_verify() {
  (cd "$fixture" && "$VERIFY" "$@")
}

expect_failure() {
  local name="$1"
  shift
  if run_verify "$@" >/dev/null 2>&1; then
    printf 'release tag guard test failed: %s unexpectedly passed\n' "$name" >&2
    exit 1
  fi
}

verified_output="$(run_verify \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid/ codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha" 2>&1)"
grep -Fq "release tag verified: tag=v0.3.359 object=$tag_object_sha commit=$source_sha forgejo_signer=release-guard" \
  <<<"$verified_output"

# Runners register against the same instance's internal Tailnet name.
CODEWIRE_FORGEJO_INTERNAL_URL=https://forgejo.example.invalid run_verify \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://forgejo.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha" >/dev/null

# Forgejo's verdict is required; every other response fails closed.
for mode in unverified no-signer commit-signature sha-mismatch malformed not-found server-error transport; do
  if FAKE_TAG_API_MODE="$mode" run_verify \
      workflow_dispatch refs/heads/main main v0.3.359 \
      https://git.example.invalid codewire/codewire \
      "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha" >/dev/null 2>&1; then
    printf 'release tag guard test failed: Forgejo %s response was accepted\n' "$mode" >&2
    exit 1
  fi
done
# Only the release tagger's account counts: a verified key on any other
# account, a differently spelled login, or an unset or malformed tagger
# variable fails closed (owner, 2026-10-23, #2892).
for signer in other-maintainer Release-Guard release-guard-2 ''; do
  if FAKE_TAG_SIGNER="$signer" run_verify \
      workflow_dispatch refs/heads/main main v0.3.359 \
      https://git.example.invalid codewire/codewire \
      "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha" >/dev/null 2>&1; then
    printf "release tag guard test failed: a tag signed by '%s' was accepted\n" "$signer" >&2
    exit 1
  fi
done
signer_output="$(FAKE_TAG_SIGNER=other-maintainer run_verify \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha" 2>&1)" && exit 1
grep -Fq "is signed by 'other-maintainer', not the release tagger 'release-guard'" <<<"$signer_output"
for tagger in '' 'release guard' '-release-guard' 'release-guard;id'; do
  if CODEWIRE_RELEASE_TAGGER="$tagger" run_verify \
      workflow_dispatch refs/heads/main main v0.3.359 \
      https://git.example.invalid codewire/codewire \
      "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha" >/dev/null 2>&1; then
    printf "release tag guard test failed: release tagger '%s' was accepted\n" "$tagger" >&2
    exit 1
  fi
done
if (unset CODEWIRE_RELEASE_TAGGER; run_verify \
    workflow_dispatch refs/heads/main main v0.3.359 \
    https://git.example.invalid codewire/codewire \
    "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha") >/dev/null 2>&1; then
  echo 'release tag guard test failed: verification ran without a release tagger' >&2
  exit 1
fi
if (unset GITEA_TOKEN; run_verify \
    workflow_dispatch refs/heads/main main v0.3.359 \
    https://git.example.invalid codewire/codewire \
    "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha") >/dev/null 2>&1; then
  echo 'release tag guard test failed: verification ran without a Forgejo token' >&2
  exit 1
fi
if (unset CODEWIRE_RELEASE_TAG_TEST_MODE; run_verify \
    workflow_dispatch refs/heads/main main v0.3.359 \
    https://git.example.invalid codewire/codewire \
    "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha") >/dev/null 2>&1; then
  echo 'release tag guard test failed: HTTP client override accepted outside test mode' >&2
  exit 1
fi
# The token reaches only a private curl config, never arguments or output.
all_output="$(for mode in verified unverified not-found; do
  FAKE_TAG_API_MODE="$mode" run_verify \
    workflow_dispatch refs/heads/main main v0.3.359 \
    https://git.example.invalid codewire/codewire \
    "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha" 2>&1 || true
done)"
if grep -Fq "$token_canary" <<<"$all_output" || grep -Fq "$token_canary" "$FAKE_CURL_ARGV_LOG"; then
  echo 'release tag guard test failed: Forgejo token leaked into output or arguments' >&2
  exit 1
fi

expect_failure unmerged-tag-source \
  workflow_dispatch refs/heads/main main v0.3.360 \
  https://git.example.invalid codewire/codewire \
  "$unmerged_sha" "$unmerged_tag_object" "$unmerged_sha" "$canonical_main_sha"
# The schedule picks up a pushed release tag on the same terms as a dispatch.
run_verify \
  schedule refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha" >/dev/null
expect_failure branch-schedule \
  schedule refs/heads/feature feature v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure schedule-without-tag \
  schedule refs/heads/main main '' \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure branch-recovery-dispatch \
  workflow_dispatch refs/heads/feature feature v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure missing-recovery-tag \
  workflow_dispatch refs/heads/main main '' \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure non-semver-recovery-tag \
  workflow_dispatch refs/heads/main main v0.3.359-rc1 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
# A tag push runs the tagged commit's workflow code, so it never selects a
# release, with or without a tag input.
expect_failure tag-push \
  push refs/tags/v0.3.359 v0.3.359 '' \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure tag-push-with-tag \
  push refs/tags/v0.3.359 v0.3.359 v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure branch-push \
  push refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure unconfigured-internal-server \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://forgejo.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
CODEWIRE_FORGEJO_INTERNAL_URL=https://forgejo.example.invalid expect_failure lookalike-internal-server \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://forgejo.example.invalid.evil.example codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure wrong-server \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://github.com codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
missing_source_output="$(cd "$fixture" && env -u CODEWIRE_SOURCE_URL "$VERIFY" \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha" 2>&1)" && {
  printf 'release tag guard test failed: missing CODEWIRE_SOURCE_URL unexpectedly passed\n' >&2
  exit 1
}
grep -Fq 'CODEWIRE_SOURCE_URL' <<<"$missing_source_output"
# A job's own server URL is not trusted by itself: an internal-looking server
# that is neither the canonical origin nor the configured internal URL fails.
GITHUB_SERVER_URL=https://forgejo-internal.tail.example.invalid/ expect_failure job-server-only \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://forgejo-internal.tail.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
CODEWIRE_SOURCE_URL=https://git.example.invalid/codewire/other.git expect_failure foreign-source-url \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure wrong-repository \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/other \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure missing-canonical-tag \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" '' '' "$canonical_main_sha"
expect_failure lightweight-tag \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$source_sha" '' "$canonical_main_sha"
expect_failure non-distinct-tag-object \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$source_sha" "$source_sha" "$canonical_main_sha"
expect_failure mismatched-peeled-commit \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$unmerged_sha" "$canonical_main_sha"
expect_failure invalid-source \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  not-a-sha "$tag_object_sha" "$source_sha" "$canonical_main_sha"
expect_failure unavailable-main \
  workflow_dispatch refs/heads/main main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
expect_failure unsupported-event \
  pull_request refs/pull/1/head main v0.3.359 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$tag_object_sha" "$source_sha" "$canonical_main_sha"
# An annotated tag without a signature of its own is refused even though
# Forgejo reports its commit's verified signature.
expect_failure unsigned-tag-commit-verification \
  workflow_dispatch refs/heads/main main v0.3.361 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$unsigned_tag_object" "$source_sha" "$canonical_main_sha"
unsigned_output="$(run_verify \
  workflow_dispatch refs/heads/main main v0.3.361 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$unsigned_tag_object" "$source_sha" "$canonical_main_sha" 2>&1)" && exit 1
grep -Fq "release tag 'v0.3.361' carries no SSH or OpenPGP signature of its own" <<<"$unsigned_output"

# OpenBao Transit SSH release tag verification against allowed_signers (#3013).
checked_in_allowed_signers="$ROOT/scripts/ci/trust/allowed_signers"
[[ -s "$checked_in_allowed_signers" ]] || {
  echo 'release tag guard test failed: scripts/ci/trust/allowed_signers is missing or empty' >&2
  exit 1
}
checked_in_pub="$fixture/checked-in.pub"
awk 'NF >= 3 && $1 !~ /^#/ { print $2, $3, $4; exit }' "$checked_in_allowed_signers" >"$checked_in_pub"
ssh-keygen -lf "$checked_in_pub" | grep -Fq 'SHA256:CXXHCbWVVYAlPKTcm9NAKdxiQ2wWe6d0O7OW4+q3qo0' || {
  echo 'release tag guard test failed: scripts/ci/trust/allowed_signers does not pin SHA256:CXXHCbWVVYAlPKTcm9NAKdxiQ2wWe6d0O7OW4+q3qo0' >&2
  exit 1
}

ssh-keygen -q -t ed25519 -N '' -C 'trusted-release-key' -f "$fixture/trusted_ed25519"
ssh-keygen -q -t ed25519 -N '' -C 'untrusted-release-key' -f "$fixture/untrusted_ed25519"
ssh_allowed="$fixture/allowed_signers"
printf 'n@noeljackson.com %s\n' "$(cat "$fixture/trusted_ed25519.pub")" >"$ssh_allowed"

git -C "$fixture" -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen \
  -c "user.signingkey=$fixture/trusted_ed25519" \
  tag -s -m 'release v0.3.370' v0.3.370 "$source_sha"
ssh_trusted_tag_object="$(git -C "$fixture" rev-parse v0.3.370)"

git -C "$fixture" -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen \
  -c "user.signingkey=$fixture/untrusted_ed25519" \
  tag -s -m 'release v0.3.371' v0.3.371 "$source_sha"
ssh_untrusted_tag_object="$(git -C "$fixture" rev-parse v0.3.371)"

ssh_verified_output="$(CODEWIRE_RELEASE_TAG_ALLOWED_SIGNERS="$ssh_allowed" run_verify \
  workflow_dispatch refs/heads/main main v0.3.370 \
  https://git.example.invalid/ codewire/codewire \
  "$source_sha" "$ssh_trusted_tag_object" "$source_sha" "$canonical_main_sha" 2>&1)"
grep -Fq "release tag verified: tag=v0.3.370 object=$ssh_trusted_tag_object commit=$source_sha forgejo_signer=release-guard" \
  <<<"$ssh_verified_output"
grep -Fq "release tag signature type: ssh" <<<"$ssh_verified_output"

# An SSH tag signed by an untrusted key is refused even when Forgejo claims verified.
if ssh_untrusted_output="$(CODEWIRE_RELEASE_TAG_ALLOWED_SIGNERS="$ssh_allowed" run_verify \
    workflow_dispatch refs/heads/main main v0.3.371 \
    https://git.example.invalid/ codewire/codewire \
    "$source_sha" "$ssh_untrusted_tag_object" "$source_sha" "$canonical_main_sha" 2>&1)"; then
  echo 'release tag guard test failed: untrusted SSH tag was accepted' >&2
  exit 1
fi
grep -Fq "release tag 'v0.3.371' SSH signature failed allowed_signers verification" <<<"$ssh_untrusted_output"

# A tampered SSH tag object fails allowed_signers verification.
ssh_tampered_object="$(git -C "$fixture" cat-file tag v0.3.370 |
  sed 's/^tag v0.3.370$/tag v0.3.372/; s/^release v0.3.370$/release v0.3.372 tampered/' |
  git -C "$fixture" hash-object -t tag -w --stdin)"
git -C "$fixture" update-ref refs/tags/v0.3.372 "$ssh_tampered_object"
if CODEWIRE_RELEASE_TAG_ALLOWED_SIGNERS="$ssh_allowed" run_verify \
    workflow_dispatch refs/heads/main main v0.3.372 \
    https://git.example.invalid/ codewire/codewire \
    "$source_sha" "$ssh_tampered_object" "$source_sha" "$canonical_main_sha" >/dev/null 2>&1; then
  echo 'release tag guard test failed: tampered SSH tag was accepted' >&2
  exit 1
fi

# allowed_signers override is refused outside synthetic test mode.
if CODEWIRE_RELEASE_TAG_TEST_MODE=0 CODEWIRE_RELEASE_TAG_ALLOWED_SIGNERS="$ssh_allowed" run_verify \
    workflow_dispatch refs/heads/main main v0.3.370 \
    https://git.example.invalid/ codewire/codewire \
    "$source_sha" "$ssh_trusted_tag_object" "$source_sha" "$canonical_main_sha" >/dev/null 2>&1; then
  echo 'release tag guard test failed: allowed_signers override accepted outside test mode' >&2
  exit 1
fi
expect_failure mismatched-signed-tag-name \
  workflow_dispatch refs/heads/main main v0.3.363 \
  https://git.example.invalid codewire/codewire \
  "$source_sha" "$embedded_name_tag_object" "$source_sha" "$canonical_main_sha"

CONFIRM="$ROOT/scripts/ci/release/confirm-release-checkout.sh"
confirm() {
  RELEASE_TAG="$1" SOURCE_SHA="$2" TAG_OBJECT_SHA="$3" "$CONFIRM" "$fixture"
}
expect_unconfirmed() {
  local name="$1" expected="$2"
  shift 2
  local output
  if output="$(confirm "$@" 2>&1)"; then
    printf 'release checkout test failed: %s was confirmed\n' "$name" >&2
    exit 1
  fi
  grep -Fq "$expected" <<<"$output" || {
    printf 'release checkout test failed: %s: %s\n' "$name" "$output" >&2
    exit 1
  }
}
git -C "$fixture" switch -q --detach v0.3.359
confirm v0.3.359 "$source_sha" "$tag_object_sha" |
  grep -Fqx "release checkout confirmed: tag=v0.3.359 object=$tag_object_sha commit=$source_sha"
expect_unconfirmed other-source 'not the selected source' v0.3.359 "$unmerged_sha" "$tag_object_sha"
expect_unconfirmed moved-tag "is now object $tag_object_sha" v0.3.359 "$source_sha" "$embedded_name_tag_object"
expect_unconfirmed missing-tag 'has no tag v0.3.399' v0.3.399 "$source_sha" "$tag_object_sha"
git -C "$fixture" tag v0.3.364
expect_unconfirmed lightweight-tag 'not an annotated tag object' v0.3.364 "$source_sha" "$source_sha"
expect_unconfirmed non-semver-tag 'is not exact semver' v0.3.359-rc1 "$source_sha" "$tag_object_sha"
expect_unconfirmed empty-source 'selected source is not a commit ID' v0.3.359 '' "$tag_object_sha"
expect_unconfirmed empty-object 'selected tag object is not an object ID' v0.3.359 "$source_sha" ''
git -C "$fixture" switch -q main

mapfile -t recovery_tags < <(
  "$COMPUTE_TAGS" registry.example.invalid/codewire services "$source_sha" v0.3.359 \
    refs/heads/main main
)
[[ "${recovery_tags[*]}" == \
  "registry.example.invalid/codewire/services:${source_sha} registry.example.invalid/codewire/services:v0.3.359" ]]

mapfile -t push_tags < <(
  "$COMPUTE_TAGS" registry.example.invalid/codewire services "$source_sha" v0.3.359 \
    refs/tags/v0.3.359 v0.3.359
)
[[ "${push_tags[*]}" == \
  "registry.example.invalid/codewire/services:${source_sha} registry.example.invalid/codewire/services:v0.3.359" ]]

mapfile -t dev_tags < <(
  "$COMPUTE_TAGS" registry.example.invalid/codewire services "$source_sha" '' \
    refs/heads/main main
)
[[ "${dev_tags[*]}" == \
  "registry.example.invalid/codewire/services:${source_sha}" ]]

mapfile -t direct_tag_tags < <(
  "$COMPUTE_TAGS" registry.example.invalid/codewire services "$source_sha" '' \
    refs/tags/v0.3.359 v0.3.359
)
[[ "${direct_tag_tags[*]}" == \
  "registry.example.invalid/codewire/services:${source_sha} registry.example.invalid/codewire/services:v0.3.359" ]]

deploy_workflow="$ROOT/.gitea/workflows/deploy-prod.yaml"
cli_workflow="$ROOT/.gitea/workflows/cli-release.yaml"
image_builder="$ROOT/scripts/ci/images/build-push-image.sh"
installer="$ROOT/apps/cli/install.sh"
cli_readme="$ROOT/apps/cli/README.md"
release_public_key="$ROOT/apps/cli/GPG_PUBLIC_KEY.asc"
package_script="$ROOT/scripts/ci/release/package-cw-release.sh"
sign_script="$ROOT/scripts/ci/release/sign-cw-release.sh"

grep -Fq '  workflow_dispatch:' "$deploy_workflow"
grep -Fq '  release-selection:' "$deploy_workflow"
# Each release workflow names the release tagger, records the selected tag
# object, and confirms every later tag checkout against the selection before
# its next step.
assert_confirmed_checkouts() {
  local workflow="$1" expected="$2"
  grep -Fq '  CODEWIRE_RELEASE_TAGGER: ${{ vars.CODEWIRE_RELEASE_TAGGER }}' "$workflow" || return 1
  grep -Fq "          printf 'tag_object_sha=%s\\n' \"\$remote_object_sha\" >> \"\$GITHUB_OUTPUT\"" "$workflow" || return 1
  grep -Fq '      tag_object_sha: ${{ steps.select.outputs.tag_object_sha }}' "$workflow" || return 1
  python3 -I - "$workflow" "$expected" <<'PY'
import re
import sys

text = open(sys.argv[1]).read()
expected = int(sys.argv[2])
checkout = re.compile(
    r"      - uses: noel/actions-checkout@[0-9a-f]{40}\n"
    r"(?:        if: (?P<if>[^\n]+)\n)?"
    r"        with:\n"
    r"          ref: refs/tags/\$\{\{ needs\.release-selection\.outputs\.release_tag \}\}\n"
    r"          path: \.release-source\n"
    r"(?:          fetch-depth: 0\n)?\n")
confirm = (
    "      - name: Confirm selected release checkout\n"
    "{condition}"
    "        env:\n"
    "          RELEASE_TAG: ${{{{ needs.release-selection.outputs.release_tag }}}}\n"
    "          SOURCE_SHA: ${{{{ needs.release-selection.outputs.source_sha }}}}\n"
    "          TAG_OBJECT_SHA: ${{{{ needs.release-selection.outputs.tag_object_sha }}}}\n"
    "        run: scripts/ci/release/confirm-release-checkout.sh .release-source\n")
found = list(checkout.finditer(text))
if len(found) != expected:
    sys.exit(f"{len(found)} later tag checkouts, expected {expected}")
for match in found:
    condition = f"        if: {match['if']}\n" if match["if"] else ""
    if not text.startswith(confirm.format(condition=condition), match.end()):
        line = text.count("\n", 0, match.start()) + 1
        sys.exit(f"tag checkout at line {line} is not confirmed before its next step")
if text.count("ref: refs/tags/${{ needs.release-selection.outputs.release_tag }}") != expected:
    sys.exit("a later tag checkout has an unexpected shape")
PY
}
assert_confirmed_checkouts "$deploy_workflow" 1
assert_confirmed_checkouts "$cli_workflow" 10
# One release run runs one main commit (#5009): every checkout is either main
# pinned to the run's own commit, so a merge to main mid-release changes none
# of its scripts, or the selected tag into .release-source, the only build
# source. A checkout with no ref takes main as it is when that job starts.
assert_pinned_checkouts() {
  python3 -I - "$1" <<'PY'
import re
import sys

text = open(sys.argv[1]).read()
steps = re.split(r"\n(?=      - )", text.split("\njobs:\n", 1)[1])
tag = "refs/tags/${{ needs.release-selection.outputs.release_tag }}"
bad = []
for step in steps:
    if not re.match(r"      - uses: noel/actions-checkout@[0-9a-f]{40}\n", step + "\n"):
        continue
    refs = re.findall(r"^          ref: (.*)$", step, re.M)
    paths = re.findall(r"^          path: (.*)$", step, re.M)
    if refs == ["${{ github.sha }}"] and not paths:
        continue
    if refs == [tag] and paths == [".release-source"]:
        continue
    bad.append(step.splitlines()[0] + f" ref={refs} path={paths}")
if bad:
    sys.exit("a release checkout is neither the run's main commit nor the selected tag: " + "; ".join(bad))
PY
}
assert_pinned_checkouts "$deploy_workflow"
assert_pinned_checkouts "$cli_workflow"
for workflow in "$deploy_workflow" "$cli_workflow"; do
  for mutation in \
      '0,/^          ref: \${{ github.sha }}$/{/^          ref: \${{ github.sha }}$/d}' \
      '0,/^          ref: \${{ github.sha }}$/{s/^          ref: \${{ github.sha }}$/          ref: main/}' \
      '0,/^          ref: refs\/tags\//{s/^          ref: refs\/tags\/.*$/          ref: refs\/heads\/main/}'; do
    sed "$mutation" "$workflow" >"$fixture/unpinned.yaml"
    cmp -s "$workflow" "$fixture/unpinned.yaml" &&
      { printf 'pinned checkout mutation did not apply: %s\n' "$mutation" >&2; exit 1; }
    if assert_pinned_checkouts "$fixture/unpinned.yaml" 2>/dev/null; then
      printf 'release workflow fixture accepted a checkout off the run commit or tag: %s\n' "$mutation" >&2
      exit 1
    fi
  done
done
# Release selection composes its proofs in order (#2892): the tag's own
# signature, the workspace image pin, then the receipt's source evidence,
# whose accepted answer and scope are both required.
assert_composed_selection() {
  python3 -I - "$1" "$2" <<'PY'
import sys

text = open(sys.argv[1]).read()
kind = sys.argv[2]
start = text.index("      - name: Select exact canonical release source\n")
step = text[start:text.index("\n\n", start)]
if kind == "deploy":
    receipt_call = "scripts/ci/receipts/verify-release-tag-receipt.sh --source-evidence --server-only)\"\n"
    receipt_scope = "grep -Fxq 'release_tag_scope=source-evidence-server-only' <<<\"$receipt\"\n"
elif kind == "cli":
    receipt_call = "scripts/ci/receipts/verify-release-tag-receipt.sh --source-evidence)\"\n"
    receipt_scope = "grep -Fxq 'release_tag_scope=source-evidence' <<<\"$receipt\"\n"
    if "--server-only" in step:
        sys.exit("cli-release must not bypass the CLI dry-run gate with --server-only")
else:
    sys.exit(f"unexpected selection kind: {kind}")
order = [
    "scripts/ci/release/verify-release-tag-ref.sh \\\n",
    'python3 scripts/ci/images/workspace-image-pin.py check --release --commit "$source_sha"\n',
    'PREFLIGHT_RELEASE_TAG_REF="refs/tags/${selected_tag}" \\\n',
    'PREFLIGHT_RELEASE_TAG_OBJECT_SHA="$remote_object_sha" \\\n',
    receipt_call,
    "grep -Fxq 'release_tag_receipt=accepted' <<<\"$receipt\"\n",
    receipt_scope,
]
# cli-release's selection no longer waits for Production: its signing jobs
# do (wait-for-production-accepted.sh, test-cli-release-workflow.py, #4492).
if "require-production-accepted.sh" in step:
    sys.exit("release selection waits for Production; the signing jobs do")
order.append("printf 'release_tag=%s\\n' \"$selected_tag\" >> \"$GITHUB_OUTPUT\"\n")
position = 0
for line in order:
    found = step.find(line, position)
    if found < 0:
        sys.exit(f"release selection lacks, or misorders: {line.strip()}")
    position = found + len(line)
if "GITEA_TOKEN: ${{ github.token }}" not in step:
    sys.exit("release selection does not give the receipt the job token")
PY
}
assert_composed_selection "$deploy_workflow" deploy
assert_composed_selection "$cli_workflow" cli
# The scheduled pickup (#2892, Forgejo's security guidance): the pending job
# holds only the job token, on the trusted light runner so the release's first
# job doesn't queue behind the untrusted runner's gates (#5009); release selection verifies the tag from main's
# checkout before anything checks out or runs tag content, and no credential
# step runs before that; tag values reach scripts only through env; a release
# is never cancelled mid-flight.
assert_scheduled_pickup() {
  python3 -I - "$1" "$2" "$3" "$RUNS_ON_UNTRUSTED_LIGHT" "$RUNS_ON_TRUSTED_LIGHT" <<'PY'
import json
import re
import sys

import yaml

path, workflow, cron, untrusted_light, trusted_light = sys.argv[1:]
text = open(path).read()
document = yaml.safe_load(text)
on = document.get("on", document.get(True))
if on.get("schedule") != [{"cron": cron}]:
    sys.exit(f"{workflow} is not scheduled at {cron}")
# Forgejo neither queues nor cancels a run that sets cancel-in-progress false
# with no group. With no block each tick cancels the delivery before it; with
# any group, even one named by github.run_id, every run queues.
if document.get("concurrency") != {"group": "", "cancel-in-progress": False}:
    sys.exit(f"{workflow} lets Forgejo queue its runs or cancel one in flight")
jobs = document["jobs"]
if list(jobs)[:2] != ["pending", "release-selection"]:
    sys.exit(f"{workflow} does not start with pending, then release selection")
pending = jobs["pending"]
if pending.get("runs-on") != trusted_light or pending.get("needs") or pending.get("enable-openid-connect"):
    sys.exit("the pending job is not the first job, on the trusted light runner with the job token alone")
steps = pending["steps"]
if (len(steps) != 3 or steps[0].get("with") != {"ref": "${{ github.sha }}"}
        or not steps[0]["uses"].startswith("noel/actions-checkout@")):
    sys.exit("the pending job does more than check out main, take its release turn and find the release")
# One delivery at a time without a queue (release-turn.py; owner, 2026-11-12):
# the turn reads run state with the job token alone, and the finder runs only
# on this run's turn.
if (steps[1].get("id") != "turn"
        or steps[1].get("run") != f"python3 -I -B scripts/ci/release/release-turn.py {workflow}"
        or set(steps[1].get("env", {})) != {"GITEA_TOKEN"}):
    sys.exit("the pending job does not take its release turn with the job token alone")
if steps[2].get("run") != f"scripts/ci/release/find-pending-release.sh {workflow}":
    sys.exit("the pending job does not run the release finder")
# cli-release's finder also names nothing on a kernel builder mirror refresh (#5619).
finder_if = "${{ steps.turn.outputs.turn == 'go' }}"
if workflow == "cli-release":
    finder_if = ("${{ steps.turn.outputs.turn == 'go' && !(github.event_name == 'workflow_dispatch'"
                 " && inputs.kernel_builder_mirror) }}")
if steps[2].get("if") != finder_if:
    sys.exit("the release finder runs without this run's turn")
if set(steps[2].get("env", {})) - {"GITEA_TOKEN", "DISPATCHED_TAG", "DISPATCHED_R2_PUBLICATION",
                                     "DISPATCHED_R2_PROMOTE_CHANNEL"}:
    sys.exit("the pending job receives more than the job token and the dispatch inputs")
selection = jobs["release-selection"]
if selection.get("needs") != ["pending"] or selection.get("if") != "${{ needs.pending.outputs.release_tag != '' }}":
    sys.exit("release selection runs without a pending release")
if selection.get("runs-on") != untrusted_light:
    sys.exit("release selection is not unprivileged")
for step in selection["steps"]:
    if "uses" in step and "with" in step and step["with"].get("ref", "${{ github.sha }}") != "${{ github.sha }}":
        sys.exit("release selection checks out tag content")
    if re.search(r"fetch-openbao|fetch-forgejo|ACTIONS_ID_TOKEN|bao ", step.get("run", "")):
        sys.exit("release selection runs a credential step")
first = next(index for index, step in enumerate(selection["steps"]) if step.get("id") == "select")
script = selection["steps"][first]["run"]
verify = script.index("scripts/ci/release/verify-release-tag-ref.sh")
for later in ("workspace-image-pin.py", "verify-release-tag-receipt.sh", "GITHUB_OUTPUT"):
    if script.index(later) < verify:
        sys.exit(f"release selection runs {later} before verifying the tag")
# Every job after release selection needs it, so none runs unverified. The
# one exception is the kernel builder mirror refresh (#5619), which reads no
# release tag at all and runs only when dispatched for it, never with a release.
for mirror_name in ("kernel-builder-mirror-collect", "kernel-builder-mirror-record"):
    mirror = jobs.get(mirror_name)
    if mirror is None:
        continue
    if mirror.get("if") != ("${{ github.event_name == 'workflow_dispatch' && inputs.kernel_builder_mirror"
                            " && github.ref == 'refs/heads/main' }}"):
        sys.exit(f"{mirror_name} runs without its dispatch input, or off main")
    if "release_tag" in json.dumps(mirror) or "release-selection" in json.dumps(mirror):
        sys.exit(f"{mirror_name} reads the release it does not verify")
for name, job in jobs.items():
    if name in ("pending", "release-selection", "kernel-builder-mirror-collect", "kernel-builder-mirror-record"):
        continue
    if "kernel-builder-mirror" in json.dumps(job.get("needs") or []):
        sys.exit(f"{name} depends on the kernel builder mirror")
    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else needs
    if "release-selection" not in needs:
        sys.exit(f"{name} can run before the tag is verified")
# Tag values never interpolate into a shell script.
for name, job in jobs.items():
    for step in job.get("steps", []):
        run = step.get("run", "")
        if re.search(r"\$\{\{[^}]*(release_tag|inputs\.)[^}]*\}\}", run):
            sys.exit(f"{name} interpolates a tag value into a shell script")
PY
}
assert_scheduled_pickup "$deploy_workflow" deploy-prod '*/5 * * * *'
assert_scheduled_pickup "$cli_workflow" cli-release '2-59/5 * * * *'
for mutation in "s|    - cron: '\*/5 \* \* \* \*'|    - cron: '0 * * * *'|" \
    "s|^  group: ''\$|  group: deploy-prod-release-\${{ github.run_id }}|" \
    '/^concurrency:$/,/^$/d' \
    "/        if: \${{ steps.turn.outputs.turn == 'go' }}/d" \
    's|release-turn.py deploy-prod|release-turn.py cli-release|' \
    '/^  pending:/,/^  release-selection:/{s|CODEWIRE_CI_RUNNER_TRUSTED_LIGHT|CODEWIRE_CI_RUNNER_UNTRUSTED_LIGHT|g}' \
    "s|    if: \${{ needs.pending.outputs.release_tag != '' }}|    if: true|" \
    's|          source_sha="\$remote_peeled_sha"|          source_sha="$remote_peeled_sha"; scripts/ci/setup/fetch-openbao-harbor-credentials.sh --pull u p|' \
    '/^  release-selection:/,/^  publish-release:/{s|^          fetch-depth: 0$|          fetch-depth: 0\n          ref: refs/tags/v0.0.1|}' \
    's|        run: scripts/ci/release/confirm-release-checkout.sh .release-source|        run: echo ${{ needs.release-selection.outputs.release_tag }}|'; do
  sed "$mutation" "$deploy_workflow" >"$fixture/scheduled-deploy-prod.yaml"
  cmp -s "$deploy_workflow" "$fixture/scheduled-deploy-prod.yaml" &&
    { printf 'scheduled pickup mutation did not apply: %s\n' "$mutation" >&2; exit 1; }
  if assert_scheduled_pickup "$fixture/scheduled-deploy-prod.yaml" deploy-prod '*/5 * * * *' 2>/dev/null; then
    printf 'scheduled pickup fixture accepted: %s\n' "$mutation" >&2
    exit 1
  fi
done
for mutation in 's/--source-evidence)"/)"/' 's/--source-evidence)"/--source-evidence --server-only)"/' \
    "/release_tag_scope=source-evidence/d" '/workspace-image-pin.py check --release/d'; do
  sed "$mutation" "$cli_workflow" >"$fixture/composed-cli-release.yaml"
  if assert_composed_selection "$fixture/composed-cli-release.yaml" cli 2>/dev/null; then
    printf 'release workflow fixture accepted CLI selection mutation: %s\n' "$mutation" >&2
    exit 1
  fi
done
for mutation in 's/--source-evidence --server-only)"/--source-evidence)"/' 's/--source-evidence --server-only)"/)"/' \
    "/release_tag_scope=source-evidence-server-only/d" '/workspace-image-pin.py check --release/d'; do
  sed "$mutation" "$deploy_workflow" >"$fixture/composed-deploy-prod.yaml"
  if assert_composed_selection "$fixture/composed-deploy-prod.yaml" deploy 2>/dev/null; then
    printf 'release workflow fixture accepted deploy-prod selection mutation: %s\n' "$mutation" >&2
    exit 1
  fi
done
unconfirmed_workflow="$fixture/unconfirmed-deploy-prod.yaml"
python3 -I - "$deploy_workflow" "$unconfirmed_workflow" <<'PY'
import sys

text = open(sys.argv[1]).read()
step = text.index("      - name: Confirm selected release checkout\n")
end = text.index("\n\n", step) + 2
open(sys.argv[2], "w").write(text[:step] + text[end:])
PY
if assert_confirmed_checkouts "$unconfirmed_workflow" 9 2>/dev/null; then
  echo 'release workflow fixture accepted a tag checkout without confirmation' >&2
  exit 1
fi
for workflow in "$deploy_workflow" "$cli_workflow"; do
  sed -n '/- name: Select exact canonical release source/,/scripts\/ci\/release\/verify-release-tag-ref\.sh/p' \
    "$workflow" | grep -Fq '          GITEA_TOKEN: ${{ github.token }}' || {
    printf '%s does not pass the Forgejo token to release tag verification\n' "$workflow" >&2
    exit 1
  }
done
grep -Fq "[ \"\$GITHUB_REF\" = 'refs/heads/main' ]" "$deploy_workflow"
grep -Fq '          path: .release-source' "$deploy_workflow"
grep -Fq '+refs/heads/main:refs/remotes/origin/main' "$deploy_workflow"
if grep -Fq '.release-control' "$deploy_workflow"; then
  echo 'deploy workflow must not load recovery control from the selected tag' >&2
  exit 1
fi
# One protected job publishes the release (#3246), and nothing follows it: a
# release builds nothing (#2892).
[[ "$(grep -Fc '    needs: [release-selection]' "$deploy_workflow")" -eq 1 ]]
[[ "$(grep -c '^    needs: .*publish-release' "$deploy_workflow")" -eq 0 ]]
if grep -Eq 'build-(base|workspace)-support-image' "$deploy_workflow"; then
  echo 'production support publication still crosses a runner job-output boundary' >&2
  exit 1
fi
# The support pair main published is reused, never built
# (test-deploy-prod-workflow.sh).
[[ "$(grep -Fc '        run: scripts/ci/release/finish-prod-release.sh' "$deploy_workflow")" -eq 1 ]]
[[ "$(grep -Fc 'build-support-platform.sh' "$deploy_workflow")" -eq 0 ]]
[[ "$(grep -Fc '          ref: refs/tags/${{ needs.release-selection.outputs.release_tag }}' "$deploy_workflow")" -eq 1 ]]
[[ "$(grep -Fc '          CODEWIRE_RELEASE_TAG: ${{ needs.release-selection.outputs.release_tag }}' "$deploy_workflow")" -eq 1 ]]
[[ "$(grep -Fc '          CODEWIRE_SOURCE_SHA: ${{ needs.release-selection.outputs.source_sha }}' "$deploy_workflow")" -eq 1 ]]
[[ "$(grep -Fc '          CODEWIRE_SOURCE_DIR: .release-source' "$deploy_workflow")" -eq 2 ]]
[[ "$(grep -Fc "          REQUIRE_EXISTING_SOURCE_IMAGE: '1'" "$deploy_workflow")" -eq 1 ]]
if grep -Fq 'CODEWIRE_PUBLISH_LATEST' "$deploy_workflow"; then
  echo 'production image workflow still publishes a moving latest alias' >&2
  exit 1
fi
[[ "$(grep -Fc '        run: scripts/ci/release/alias-release-images.sh' "$deploy_workflow")" -eq 1 ]]
if grep -Fq 'scripts/ci/images/build-push-image.sh' "$deploy_workflow"; then
  echo 'production builds an image outside the native support jobs and the alias helper' >&2
  exit 1
fi
grep -Fq '  publish-release:' "$deploy_workflow"
grep -Fq 'scripts/ci/images/image-bundle.py create' "$deploy_workflow"
grep -Fq -- '--environment prod' "$deploy_workflow"
# shellcheck disable=SC2016
grep -Fq -- '--source-sha "$SOURCE_SHA"' "$deploy_workflow"
[[ "$(grep -Fc 'scripts/ci/images/publish-image-to-ghcr.sh' "$deploy_workflow")" -eq 1 ]]
# shellcheck disable=SC2016
grep -Fxq '"$ROOT/scripts/ci/deploy/dispatch-deploy-prod.sh" "$tag"' "$ROOT/scripts/ci/release/finish-prod-release.sh"
if grep -Fq 'CODEWIRE_DEPLOY_PROMOTION_TOKEN' "$deploy_workflow"; then
  echo 'production dispatch retains the static deploy credential' >&2
  exit 1
fi
if grep -Eq 'CODEWIRE_DEPLOY_PROMOTION_USERNAME|promote-image-bundle|promote \.release-source|promotion-receipt|observe-production:|deploy-prod-observer\.sh|gitea-(upload|download)-artifact|kubectl|helm' \
  "$deploy_workflow"; then
  echo 'production workflow still contains direct deploy writes, receipt transport, or observation' >&2
  exit 1
fi

if grep -Fq "    tags: ['v*']" "$cli_workflow"; then
  echo 'CLI publication still grants release behavior to tag-owned workflow code' >&2
  exit 1
fi
if grep -q '^enable-openid-connect:' "$cli_workflow"; then
  echo 'CLI release exposes Forgejo OIDC to the compilation job' >&2
  exit 1
fi
if grep -Fq '.release-control' "$cli_workflow"; then
  echo 'CLI workflow must not load recovery control from the selected tag' >&2
  exit 1
fi
build_release="$(sed -n '/^  build-release:/,/^  package-release:/p' "$cli_workflow")"
package_release="$(sed -n '/^  package-release:/,$p' "$cli_workflow")"
assert_release_publication_boundary() {
  local workflow="$1"
  local publish_step
  publish_step="$(awk '
    /^      - name: Publish signed release assets$/ { in_step = 1 }
    in_step && /^      - / && $0 !~ /^      - name: Publish signed release assets$/ { exit }
    in_step { print }
  ' "$workflow")"

  grep -Fq '          gpg --verify dist/cw-release/SHA256SUMS.asc dist/cw-release/SHA256SUMS' <<<"$publish_step" || return 1
  grep -Fq '          GITEA_TOKEN: ${{ github.token }}' <<<"$publish_step" || return 1
  grep -Fq '../scripts/ci/setup/fetch-openbao-github-mirror-credentials.sh' <<<"$publish_step" || return 1
  grep -Fq '../scripts/ci/release/mint-github-app-token.sh' <<<"$publish_step" || return 1
  grep -Fq '          export GH_MIRROR_TOKEN_FILE="$github_work/token"' <<<"$publish_step" || return 1
  if grep -Eq 'MIRROR_GITHUB_(APP_ID|INSTALLATION_ID|PRIVATE_KEY).*secrets\.' <<<"$publish_step"; then
    echo 'CLI release still reads the retired Forgejo GitHub App secret tuple' >&2
    return 1
  fi
  grep -Fq "          CW_REQUIRE_GITHUB_MIRROR: '1'" <<<"$publish_step" || return 1
  grep -Fq '          CW_RELEASE_SOURCE_SHA: ${{ needs.release-selection.outputs.source_sha }}' <<<"$publish_step" || return 1
  grep -Fq '          CW_RELEASE_TAG_OBJECT_SHA: ${{ needs.release-selection.outputs.tag_object_sha }}' <<<"$publish_step" || return 1
  grep -Fq '          ../scripts/ci/release/publish-cw-release.sh "$RELEASE_TAG" dist/cw-release' <<<"$publish_step" || return 1
  if grep -Eq "node <<'NODE'|api\.github\.com/app/installations/|mirror_token=|token_json=" <<<"$publish_step"; then
    echo 'CLI release workflow still implements GitHub publication instead of invoking the publication script' >&2
    return 1
  fi
  if ! awk '
    /^      - name: Publish signed release assets$/ { in_step = 1 }
    in_step && /^      - / && $0 !~ /^      - name: Publish signed release assets$/ { exit }
    in_step && /\.\.\/scripts\/ci\/release\/publish-cw-release\.sh "\$RELEASE_TAG" dist\/cw-release/ { seen = 1; next }
    seen && /^[[:space:]]*$/ { next }
    seen && /^          / { trailing_command = 1; exit }
    END { exit (seen && !trailing_command) ? 0 : 1 }
  ' "$workflow"; then
    echo 'CLI release workflow performs work after publication inside the publication boundary' >&2
    return 1
  fi
  if grep -Fq '      - name: Publish release assets' "$workflow"; then
    echo 'CLI release workflow leaves publication outside the publication boundary' >&2
    return 1
  fi
  return 0
}

assert_release_publication_boundary "$cli_workflow"
package_only_workflow="$fixture/package-only-cli-release.yaml"
sed '/publish-cw-release\.sh/d' "$cli_workflow" >"$package_only_workflow"
if assert_release_publication_boundary "$package_only_workflow"; then
  echo 'CLI release workflow fixture accepted packaging without publication' >&2
  exit 1
fi
trailing_publication_workflow="$fixture/trailing-publication-cli-release.yaml"
sed '/publish-cw-release\.sh "\$RELEASE_TAG" dist\/cw-release/a\
          echo unexpected-after-publication' "$cli_workflow" >"$trailing_publication_workflow"
if assert_release_publication_boundary "$trailing_publication_workflow" >/dev/null 2>&1; then
  echo 'CLI release workflow fixture accepted work after publication' >&2
  exit 1
fi

# The signing key is read from OpenBao only inside the signing step, after a
# successful credential-free build. No step receives a Forgejo Actions secret,
# and compilation never receives signing material.
sign_step="$(sed -n '/- name: Sign release delivery/,/- name: /p' <<<"$package_release")"
grep -Fq '../scripts/ci/setup/fetch-openbao-release-signing-key.sh "$signing_work/key"' <<<"$sign_step" || {
  echo 'CLI release signing does not read its key from OpenBao' >&2
  exit 1
}
key_readers="$(grep -c 'fetch-openbao-release-signing-key\.sh' "$cli_workflow" || true)"
[ "$key_readers" -eq 1 ] || {
  echo 'CLI release workflow reads the signing key outside the signing step' >&2
  exit 1
}
if grep -Fq 'secrets.' "$cli_workflow"; then
  echo 'CLI release workflow reads a Forgejo Actions secret' >&2
  exit 1
fi
for name in \
  CW_RELEASE_GPG_PRIVATE_KEY \
  CW_RELEASE_GPG_PASSPHRASE \
  CW_RELEASE_GPG_KEY_ID \
  fetch-openbao-release-signing-key \
  fetch-openbao-macos-signing; do
  if grep -Fq "$name" <<<"$build_release"; then
    printf 'CLI compilation receives %s\n' "$name" >&2
    exit 1
  fi
done

# The release suites are independent; they run side by side, about 50 s in
# order. A quiet suite prints only its failure line.
# shellcheck source=scripts/ci/verify/side-by-side.sh
source "$ROOT/scripts/ci/verify/side-by-side.sh"
run_side_by_side <<'SUITES'
"$ROOT/scripts/ci/tests/test-verify-cw-release-signing-key.sh"
python3 -B "$ROOT/scripts/ci/tests/test-cw-install.py" >/dev/null 2>&1 || { echo 'public installer tests failed' >&2; exit 1; }
python3 -B "$ROOT/scripts/ci/tests/test-cw-windows-packaging.py" >/dev/null 2>&1 || { echo 'Windows packaging and installer tests failed' >&2; exit 1; }
"$ROOT/scripts/ci/tests/test-publish-cw-release.sh"
python3 -B "$ROOT/scripts/ci/tests/test-cli-release-workflow.py"
python3 -B "$ROOT/scripts/ci/tests/test-cw-release-delivery.py" >/dev/null 2>&1 || { echo 'cw release delivery tests failed' >&2; exit 1; }
python3 -B "$ROOT/scripts/ci/tests/test-cw-release-r2.py" >/dev/null 2>&1 || { echo 'cw release R2 publisher tests failed' >&2; exit 1; }
python3 -B "$ROOT/scripts/ci/tests/test-nix-release-pin.py" >/dev/null 2>&1 || { echo 'Nix release pin tests failed' >&2; exit 1; }
python3 -B "$ROOT/scripts/ci/tests/test-package-cw-release.py" >/dev/null 2>&1 || { echo 'cw release packaging tests failed' >&2; exit 1; }
python3 -B "$ROOT/scripts/ci/tests/test-local-runtime-parts.py" >/dev/null 2>&1 || { echo 'local runtime parts and source pin tests failed' >&2; exit 1; }
python3 -B "$ROOT/scripts/ci/tests/test-kernel-builder-mirror.py" >/dev/null 2>&1 || { echo 'kernel builder mirror tests failed' >&2; exit 1; }
"$ROOT/scripts/ci/tests/test-dry-run-superseded.sh" >/dev/null
"$ROOT/scripts/ci/tests/test-dry-run-deferral.sh" >/dev/null
"$ROOT/scripts/ci/tests/test-dispatch-source.sh" >/dev/null
"$ROOT/scripts/ci/tests/test-fetch-openbao-releases-r2-credentials.sh"
"$ROOT/scripts/ci/tests/test-fetch-openbao-release-pin-bot-token.sh"
"$ROOT/scripts/ci/tests/test-propose-nix-release-pin.sh" >/dev/null
"$ROOT/scripts/ci/tests/test-dispatch-homebrew-tap.sh" >/dev/null
"$ROOT/scripts/ci/tests/test-fetch-openbao-release-signing-key.sh"
"$ROOT/scripts/ci/tests/test-fetch-openbao-macos-signing.sh"
"$ROOT/scripts/ci/tests/test-sign-macos-cw.sh"
"$ROOT/scripts/ci/tests/test-sign-macos-helper.sh"
SUITES

compiled_fingerprint="$(
  sed -n 's/^const TRUST_FINGERPRINT: &str = "\([0-9A-F]*\)";$/\1/p' \
    "$ROOT/crates/codewire-cli/src/public_fetch.rs"
)"
public_key_fingerprint="$(
  gpg --batch --show-keys --with-colons "$release_public_key" 2>/dev/null |
    awk -F: '$1 == "fpr" { print $10; exit }'
)"
[ -n "$compiled_fingerprint" ] && [ "$compiled_fingerprint" = "$public_key_fingerprint" ] || {
  echo 'cw compiled release fingerprint does not match the checked-in release key' >&2
  exit 1
}
# The first install trusts HTTPS to the release origin and SHA256SUMS; the
# installer proof above covers its refusals. cw verifies every update.
grep -Fq "ORIGIN='https://releases.codewire.sh/'" "$installer"
if grep -Eq 'https://(api\.)?github\.com|raw\.githubusercontent\.com' "$installer"; then
  echo 'installer still downloads release assets or trust from GitHub' >&2
  exit 1
fi
grep -Fq 'gpg --import apps/cli/GPG_PUBLIC_KEY.asc' "$cli_readme"
grep -Fq -- '--passphrase-fd 0' "$sign_script"
if grep -Fq -- '--passphrase "$CW_RELEASE_GPG_PASSPHRASE"' "$sign_script"; then
  echo 'release signer exposes the passphrase through process arguments' >&2
  exit 1
fi
if grep -Fq 'CW_RELEASE_GPG' "$package_script" &&
  ! grep -Fq 'must not reach release compilation' "$package_script"; then
  echo 'release packager handles signing material' >&2
  exit 1
fi

grep -Fq 'source_sha="${CODEWIRE_SOURCE_SHA:-${GITHUB_SHA:-}}"' "$image_builder"
grep -Fq 'release_tag="${CODEWIRE_RELEASE_TAG:-}"' "$image_builder"
grep -Fq 'tags_output="$(' "$image_builder"
if grep -Fq 'latest' "$COMPUTE_TAGS" || grep -Fq 'CODEWIRE_PUBLISH_LATEST' "$image_builder"; then
  echo 'image publication still contains a moving latest-tag control' >&2
  exit 1
fi
if grep -Fq ':main-' "$COMPUTE_TAGS"; then
  echo 'image tag computation still emits policy-visible ordinary-main tags' >&2
  exit 1
fi
if grep -Fq 'date +%s' "$image_builder"; then
  echo 'image builder still constructs epoch-based ordinary-main tags' >&2
  exit 1
fi
grep -Fq 'source_dir="${CODEWIRE_SOURCE_DIR:-.}"' "$image_builder"
grep -Fq '    DOCKER_CONFIG="$docker_config"' "$image_builder"
grep -Fq '    image_command=(docker buildx build --builder "$buildx_builder" --progress plain' \
  "$image_builder"
grep -Fq '    output_args=(--push --tag "$source_tag")' "$image_builder"
grep -Fq -- '--provenance="$provenance"' "$image_builder"
grep -Fq -- '--metadata-file "$build_metadata"' "$image_builder"
grep -Fq '"$credential_fetcher" "$registry_username_file" "$registry_password_file"' \
  "$image_builder"
grep -Fq 'readonly REGISTRY_HOST="${CODEWIRE_IMAGE_REGISTRY:?set to the image registry host}"' \
  "$image_builder"
if grep -Fq 'GITEA_REGISTRY_TOKEN' "$image_builder"; then
  echo 'image builder still accepts a direct registry token' >&2
  exit 1
fi
grep -Fq 'python3 scripts/ci/images/image-bundle.py candidate' "$image_builder"
grep -Fq 'git -C "$source_dir" rev-parse HEAD' "$image_builder"
grep -Fq 'checkout $checked_out_sha does not match selected source $source_sha' "$image_builder"

if [[ -e "$ROOT/keys/production-release.asc" ]]; then
  echo 'release tags are trusted through Forgejo; no pinned production key file may remain' >&2
  exit 1
fi

