#!/usr/bin/env bash
# workspace-image-pin.py verify-signature passes only when the digest carries a
# valid main-CI-verified support signature naming an ancestor commit of the
# target commit (and matching expected source/inputs when requested), and fails
# closed on unsigned images, foreign/side-branch signatures, mismatches, bad
# keys, or a hanging verifier.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT

fail() {
  printf '[test-workspace-image-pin-verify] ERROR: %s\n' "$*" >&2
  exit 1
}

work="$(mktemp -d "${TMPDIR:-/tmp}/workspace-image-pin-verify.XXXXXX")"
trap 'rm -rf "$work"' EXIT
DIGEST="sha256:$(printf 'a%.0s' {1..64})"

repo="$work/repo"
git init -q -b main "$repo"
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
mkdir -p "$repo/scripts/ci/images" "$repo/scripts/ci/trust" "$repo/images/base" "$repo/images/workspace"
install -m 755 "$ROOT/scripts/ci/images/workspace-image-pin.py" "$repo/scripts/ci/images/"
printf 'FROM debian:12\n' >"$repo/images/base/Dockerfile"
printf 'FROM base\n' >"$repo/images/workspace/Dockerfile"
printf 'synthetic support public key\n' >"$repo/scripts/ci/trust/codewire-support-signing.pub"
cat >"$repo/scripts/ci/images/verify-support-image-signatures.sh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == --workspace && $# -eq 3 ]] || exit 64
printf '%s %s\n' "$2" "$3" >>"${FAKE_VERIFY_CALLS:?}"
[[ -z "${FAKE_VERIFY_HANG:-}" ]] || exec sleep 30
[[ -n "${FAKE_SIGNED_SOURCES:-}" ]] || { echo 'no valid support signature' >&2; exit 1; }
printf 'not-a-sha\n'
printf '%s\n' $FAKE_SIGNED_SOURCES
MOCK
chmod 0755 "$repo/scripts/ci/images/verify-support-image-signatures.sh"
git -C "$repo" add -A
git -C "$repo" commit -qm 'initial workspace image definition'
base_commit="$(git -C "$repo" rev-parse HEAD)"

git -C "$repo" switch -q -c side "$base_commit"
printf 'side\n' >"$repo/side.txt"
git -C "$repo" add side.txt
git -C "$repo" commit -qm 'side commit not in main'
side_commit="$(git -C "$repo" rev-parse HEAD)"

git -C "$repo" switch -q main
printf 'unrelated\n' >"$repo/unrelated.txt"
git -C "$repo" add unrelated.txt
git -C "$repo" commit -qm 'unrelated main commit'
main_same_inputs="$(git -C "$repo" rev-parse HEAD)"

printf 'RUN echo changed\n' >>"$repo/images/workspace/Dockerfile"
git -C "$repo" commit -qam 'workspace definition changed'
main_changed_inputs="$(git -C "$repo" rev-parse HEAD)"

foreign="$(printf '7%.0s' {1..40})"
pub="$repo/scripts/ci/trust/codewire-support-signing.pub"
export CODEWIRE_IMAGE_REGISTRY=registry.example.invalid
export FAKE_VERIFY_CALLS="$work/verify.calls"

verify() {
  : >"$FAKE_VERIFY_CALLS"
  python3 "$repo/scripts/ci/images/workspace-image-pin.py" --root "$repo" verify-signature "$@"
}
refuse() {
  local name="$1" expected="$2"
  shift 2
  set +e
  verify "$@" >"$work/$name.out" 2>"$work/$name.err"
  local rc=$?
  set -e
  [[ "$rc" -ne 0 ]] || fail "$name unexpectedly passed"
  grep -Fq -- "$expected" "$work/$name.err" || fail "$name missing reason $expected: $(cat "$work/$name.err")"
}

# 1. Harbor positive case: accepts ancestor commit among foreign/side candidates.
export FAKE_SIGNED_SOURCES="$foreign $side_commit $base_commit"
verify --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub" \
  --expected-source-sha "$base_commit" --match-inputs-of "$main_same_inputs" \
  >"$work/pass-harbor.out" 2>"$work/pass-harbor.err" ||
  fail "Harbor verify-signature failed: $(cat "$work/pass-harbor.err")"
grep -Fq "carries a main-CI-verified support signature from $base_commit" "$work/pass-harbor.out" ||
  fail "missing accepted source in stdout: $(cat "$work/pass-harbor.out")"
[[ "$(cat "$FAKE_VERIFY_CALLS")" == "registry.example.invalid/codewire/workspace@$DIGEST $pub" ]] ||
  fail "unexpected verifier call: $(cat "$FAKE_VERIFY_CALLS")"

# 2. Public GHCR positive case.
verify --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub" --public \
  >"$work/pass-ghcr.out" 2>"$work/pass-ghcr.err" ||
  fail "GHCR verify-signature failed: $(cat "$work/pass-ghcr.err")"
[[ "$(cat "$FAKE_VERIFY_CALLS")" == "ghcr.io/codewiresh/workspace@$DIGEST $pub" ]] ||
  fail "unexpected GHCR verifier call: $(cat "$FAKE_VERIFY_CALLS")"

# 3. Negative cases.
FAKE_SIGNED_SOURCES='' refuse unsigned 'no valid main-CI-verified support signature' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub"

FAKE_SIGNED_SOURCES="$foreign $side_commit" refuse non-ancestor 'names a source that' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub"

FAKE_SIGNED_SOURCES="$base_commit" refuse wrong-expected-source 'names expected source' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub" \
  --expected-source-sha "$main_same_inputs"

FAKE_SIGNED_SOURCES="$base_commit" refuse inputs-mismatch 'matching workspace inputs' \
  --commit "$main_changed_inputs" --digest "$DIGEST" --public-key "$pub" \
  --match-inputs-of "$main_changed_inputs"

ln -s "$pub" "$work/key.link"
refuse symlink-key 'symbolic link' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$work/key.link"

refuse bad-digest 'not a sha256 digest' \
  --commit "$main_same_inputs" --digest 'sha256:short' --public-key "$pub"

CODEWIRE_SUPPORT_SIGNATURE_VERIFY_TIMEOUT=1 FAKE_VERIFY_HANG=1 \
  refuse hanging-verifier 'timed out' \
  --commit "$main_same_inputs" --digest "$DIGEST" --public-key "$pub"

printf '[test-workspace-image-pin-verify] Workspace image pin signature verification passed\n'
