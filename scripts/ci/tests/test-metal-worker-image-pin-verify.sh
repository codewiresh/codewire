#!/usr/bin/env bash
# The cw-metal-worker image pin (metal-worker-image-pin.py, #8109): the
# component holds one digest-only images entry, render writes only a digest,
# and the trusted verify passes only the pinned digest of the delivered commit
# with a main-CI-verified metal-worker signature (and OS-scan pass when
# required) naming a source that commit contains.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT

fail() {
  printf '[test-metal-worker-image-pin-verify] ERROR: %s\n' "$*" >&2
  exit 1
}

work="$(mktemp -d "${TMPDIR:-/tmp}/metal-worker-image-pin-verify.XXXXXX")"
trap 'rm -rf "$work"' EXIT
DIGEST="sha256:$(printf 'a%.0s' {1..64})"
OTHER_DIGEST="sha256:$(printf 'b%.0s' {1..64})"

# A fixture repository with the real pin tools and a fake signature verifier at
# the path they call.
repo="$work/repo"
git init -q -b main "$repo"
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
mkdir -p "$repo/scripts/ci/images" "$repo/scripts/ci/trust" "$repo/deployments/k8s/metal-worker"
install -m 755 "$ROOT/scripts/ci/images/metal-worker-image-pin.py" "$ROOT/scripts/ci/images/egress-image-pin.py" \
  "$repo/scripts/ci/images/"
cat >"$repo/deployments/k8s/metal-worker/kustomization.yaml" <<'YAML'
apiVersion: kustomize.config.k8s.io/v1alpha1
kind: Component

resources:
  - daemonset.yaml
YAML
printf 'synthetic public key\n' >"$repo/scripts/ci/trust/codewire-runtime-signing.pub"
cat >"$repo/scripts/ci/images/verify-runtime-image-signatures.sh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
os_scan=0
if [[ "${1:-}" == --require-os-scan ]]; then
  os_scan=1
  shift
fi
[[ "$1" == --metal-worker && $# -eq 3 ]] || exit 64
if [[ "$os_scan" -eq 1 ]]; then
  printf 'os-scan:%s\n' "$2" >>"${FAKE_VERIFY_CALLS:?}"
  [[ "${FAKE_OS_SCAN_PASS:-1}" == 1 ]] || { echo 'missing dev.codewire.os-scan=pass' >&2; exit 1; }
else
  printf '%s\n' "$2" >>"${FAKE_VERIFY_CALLS:?}"
fi
[[ -n "${FAKE_SIGNED_SOURCES:-}" ]] || { echo 'no valid signature' >&2; exit 1; }
printf 'not a commit\n'
printf '%s\n' $FAKE_SIGNED_SOURCES
MOCK
chmod 0755 "$repo/scripts/ci/images/verify-runtime-image-signatures.sh"
tool="$repo/scripts/ci/images/metal-worker-image-pin.py"
git -C "$repo" add -A
git -C "$repo" commit -qm 'no metal-worker pin'
unpinned="$(git -C "$repo" rev-parse HEAD)"
python3 "$tool" check || fail 'the unpinned component failed its check'
[[ -z "$(python3 "$tool" show --commit "$unpinned")" ]] || fail 'an unpinned commit showed a digest'

# render writes exactly one digest-only images entry.
python3 "$tool" render --digest "$DIGEST"
grep -Fq "    digest: $DIGEST" "$repo/deployments/k8s/metal-worker/kustomization.yaml" ||
  fail 'render did not write the digest into kustomization.yaml'
python3 "$tool" check || fail 'a rendered pin failed its check'
if python3 "$tool" render --digest latest 2>/dev/null; then fail 'render accepted a tag'; fi
git -C "$repo" commit -qam 'pin the signed image'
pinned="$(git -C "$repo" rev-parse HEAD)"
[[ "$(python3 "$tool" show --commit "$pinned")" == "$DIGEST" ]] || fail 'show did not read the pin'

# newName, newTag, or extra images entries in the component are refused.
printf '    newName: registry.example.invalid/codewire/metal-worker\n' >>"$repo/deployments/k8s/metal-worker/kustomization.yaml"
if python3 "$tool" check 2>/dev/null; then fail 'check accepted newName in kustomization.yaml'; fi
git -C "$repo" checkout -q -- deployments/k8s/metal-worker/kustomization.yaml
printf '    newTag: v1\n' >>"$repo/deployments/k8s/metal-worker/kustomization.yaml"
if python3 "$tool" check 2>/dev/null; then fail 'check accepted newTag in kustomization.yaml'; fi
git -C "$repo" checkout -q -- deployments/k8s/metal-worker/kustomization.yaml

git -C "$repo" switch -q -c side "$unpinned"
printf 'side\n' >"$repo/side.txt"
git -C "$repo" add -A
git -C "$repo" commit -qm 'a commit the pinned one does not contain'
side="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" switch -q main

export CODEWIRE_IMAGE_REGISTRY=registry.example.invalid
export FAKE_VERIFY_CALLS="$work/verify.calls"
verify() {
  : >"$FAKE_VERIFY_CALLS"
  python3 "$tool" verify "$@"
}
refuse() {
  local name="$1" expected="$2"
  shift 2
  if verify "$@" >"$work/$name.out" 2>"$work/$name.err"; then
    fail "$name: the check passed"
  fi
  grep -Fq -- "$expected" "$work/$name.err" || fail "$name: the refusal does not say why: $(cat "$work/$name.err")"
}

export FAKE_SIGNED_SOURCES="$side $unpinned"
verify --commit "$pinned" --digest "$DIGEST" >"$work/pass.out" 2>"$work/pass.err" ||
  fail "the pinned, signed digest was refused: $(cat "$work/pass.err")"
grep -Fq "signed by main CI from $unpinned" "$work/pass.out" || fail 'the accepted source is not named'
[[ "$(cat "$FAKE_VERIFY_CALLS")" == "registry.example.invalid/codewire/metal-worker@$DIGEST" ]] ||
  fail "the verifier did not check exactly the delivered image: $(cat "$FAKE_VERIFY_CALLS")"

verify --commit "$pinned" --digest "$DIGEST" --require-os-scan >"$work/pass-os.out" 2>"$work/pass-os.err" ||
  fail "the --require-os-scan check was refused: $(cat "$work/pass-os.err")"
[[ "$(cat "$FAKE_VERIFY_CALLS")" == "os-scan:registry.example.invalid/codewire/metal-worker@$DIGEST" ]] ||
  fail "the verifier did not receive --require-os-scan: $(cat "$FAKE_VERIFY_CALLS")"
FAKE_OS_SCAN_PASS=0 refuse missing-os-scan 'missing dev.codewire.os-scan=pass' \
  --commit "$pinned" --digest "$DIGEST" --require-os-scan

refuse other-digest "but $pinned pins $DIGEST" --commit "$pinned" --digest "$OTHER_DIGEST"
refuse no-pin 'pins no cw-metal-worker image' --commit "$unpinned" --digest "$DIGEST"
FAKE_SIGNED_SOURCES='' refuse unsigned 'is missing or has no valid main-CI-verified signature' \
  --commit "$pinned" --digest "$DIGEST"
FAKE_SIGNED_SOURCES="$side" refuse outside 'names a source that' --commit "$pinned" --digest "$DIGEST"
refuse bad-digest 'not a sha256 digest' --commit "$pinned" --digest "${DIGEST%?}"
refuse bad-commit 'not an exact commit' --commit "${pinned:0:12}" --digest "$DIGEST"
CODEWIRE_IMAGE_REGISTRY='' refuse no-registry 'not a registry host' --commit "$pinned" --digest "$DIGEST"
[[ ! -s "$FAKE_VERIFY_CALLS" ]] || fail 'malformed input reached the verifier'

printf '[test-metal-worker-image-pin-verify] the pin holds one digest and verify passes only a pinned, main-CI-signed one\n'
