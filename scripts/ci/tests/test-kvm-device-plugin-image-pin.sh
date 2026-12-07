#!/usr/bin/env bash
# The /dev/kvm device plugin image pin (kvm-device-plugin-image-pin.py, #6202): the pin
# file holds `unpinned` or one digest, render writes only a digest, and the
# trusted verify passes only the pinned digest of the delivered commit with a
# main-CI-verified kvm-device-plugin signature naming a source that commit contains.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT

fail() {
  printf '[test-kvm-device-plugin-image-pin] ERROR: %s\n' "$*" >&2
  exit 1
}

work="$(mktemp -d "${TMPDIR:-/tmp}/kvm-device-plugin-image-pin.XXXXXX")"
trap 'rm -rf "$work"' EXIT
DIGEST="sha256:$(printf 'a%.0s' {1..64})"
OTHER_DIGEST="sha256:$(printf 'b%.0s' {1..64})"

# A fixture repository with the real pin tools (the device plugin pin reuses the
# egress pin's helpers) and a fake signature verifier at the path they call.
repo="$work/repo"
git init -q -b main "$repo"
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
mkdir -p "$repo/scripts/ci/images" "$repo/scripts/ci/trust" "$repo/deployments/k8s/kvm-device-plugin"
install -m 755 "$ROOT/scripts/ci/images/kvm-device-plugin-image-pin.py" "$ROOT/scripts/ci/images/egress-image-pin.py" \
  "$repo/scripts/ci/images/"
# The fixture starts unpinned, whatever main pins now: the pin files are
# rewritten, never copied.
printf 'unpinned\n' >"$repo/deployments/k8s/kvm-device-plugin/image.digest"
cat >"$repo/deployments/k8s/kvm-device-plugin/kustomization.yaml" <<'YAML'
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
[[ "$1" == --kvm-device-plugin && $# -eq 3 ]] || exit 64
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
tool="$repo/scripts/ci/images/kvm-device-plugin-image-pin.py"
git -C "$repo" add -A
git -C "$repo" commit -qm 'no device plugin pin'
unpinned="$(git -C "$repo" rev-parse HEAD)"
python3 "$tool" check || fail 'the unpinned file failed its check'
[[ -z "$(python3 "$tool" show --commit "$unpinned")" ]] || fail 'an unpinned commit showed a digest'

# render writes exactly one digest line and updates kustomization.yaml in lockstep.
python3 "$tool" render --digest "$DIGEST"
[[ "$(cat "$repo/deployments/k8s/kvm-device-plugin/image.digest")" == "$DIGEST" ]] ||
  fail 'render did not write the digest'
grep -Fq "    digest: $DIGEST" "$repo/deployments/k8s/kvm-device-plugin/kustomization.yaml" ||
  fail 'render did not write the digest into kustomization.yaml'
python3 "$tool" check || fail 'a rendered pin failed its check'
if python3 "$tool" render --digest latest 2>/dev/null; then fail 'render accepted a tag'; fi
git -C "$repo" commit -qam 'pin the signed image'
pinned="$(git -C "$repo" rev-parse HEAD)"
[[ "$(python3 "$tool" show --commit "$pinned")" == "$DIGEST" ]] || fail 'show did not read the pin'
for bad in "$DIGEST"$'\n'"$DIGEST" 'sha256:abc' "${DIGEST^^}" ''; do
  printf '%s\n' "$bad" >"$repo/deployments/k8s/kvm-device-plugin/image.digest"
  if python3 "$tool" check 2>/dev/null; then fail "check accepted a pin of: $bad"; fi
done
git -C "$repo" checkout -q -- deployments/k8s/kvm-device-plugin/image.digest
# Drift between image.digest and kustomization.yaml, or newName/newTag in the component, is refused.
printf '%s\n' "$OTHER_DIGEST" >"$repo/deployments/k8s/kvm-device-plugin/image.digest"
if python3 "$tool" check 2>/dev/null; then fail 'check accepted drift between image.digest and kustomization.yaml'; fi
git -C "$repo" checkout -q -- deployments/k8s/kvm-device-plugin/image.digest
printf '    newName: registry.example.invalid/codewire/kvm-device-plugin\n' >>"$repo/deployments/k8s/kvm-device-plugin/kustomization.yaml"
if python3 "$tool" check 2>/dev/null; then fail 'check accepted newName in kustomization.yaml'; fi
git -C "$repo" checkout -q -- deployments/k8s/kvm-device-plugin/kustomization.yaml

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
[[ "$(cat "$FAKE_VERIFY_CALLS")" == "registry.example.invalid/codewire/kvm-device-plugin@$DIGEST" ]] ||
  fail "the verifier did not check exactly the delivered image: $(cat "$FAKE_VERIFY_CALLS")"

verify --commit "$pinned" --digest "$DIGEST" --require-os-scan >"$work/pass-os.out" 2>"$work/pass-os.err" ||
  fail "the --require-os-scan check was refused: $(cat "$work/pass-os.err")"
[[ "$(cat "$FAKE_VERIFY_CALLS")" == "os-scan:registry.example.invalid/codewire/kvm-device-plugin@$DIGEST" ]] ||
  fail "the verifier did not receive --require-os-scan: $(cat "$FAKE_VERIFY_CALLS")"
FAKE_OS_SCAN_PASS=0 refuse missing-os-scan 'missing dev.codewire.os-scan=pass' \
  --commit "$pinned" --digest "$DIGEST" --require-os-scan

refuse other-digest "but $pinned pins $DIGEST" --commit "$pinned" --digest "$OTHER_DIGEST"
refuse no-pin 'pins no device plugin image' --commit "$unpinned" --digest "$DIGEST"
FAKE_SIGNED_SOURCES='' refuse unsigned 'is missing or has no valid main-CI-verified signature' \
  --commit "$pinned" --digest "$DIGEST"
FAKE_SIGNED_SOURCES="$side" refuse outside 'names a source that' --commit "$pinned" --digest "$DIGEST"
refuse bad-digest 'not a sha256 digest' --commit "$pinned" --digest "${DIGEST%?}"
refuse bad-commit 'not an exact commit' --commit "${pinned:0:12}" --digest "$DIGEST"
CODEWIRE_IMAGE_REGISTRY='' refuse no-registry 'not a registry host' --commit "$pinned" --digest "$DIGEST"
[[ ! -s "$FAKE_VERIFY_CALLS" ]] || fail 'malformed input reached the verifier'

printf '[test-kvm-device-plugin-image-pin] the pin holds one digest and verify passes only a pinned, main-CI-signed one\n'
