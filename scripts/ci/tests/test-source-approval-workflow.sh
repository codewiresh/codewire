#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
# shellcheck source=scripts/ci/tests/fixtures/ci-runners.sh
source "$ROOT/scripts/ci/tests/fixtures/ci-runners.sh"
readonly WORKFLOW="$ROOT/.gitea/workflows/source-approval.yml"
readonly GITLEAKS_CONFIG="$ROOT/.gitleaks.toml"

FIXTURE="$(mktemp -d "${TMPDIR:-/tmp}/codewire-source-approval.XXXXXX")"
trap 'rm -rf "$FIXTURE"' EXIT

fail() {
  printf '[test-source-approval-workflow] ERROR: %s\n' "$*" >&2
  exit 1
}

[[ -f "$WORKFLOW" ]] || fail 'source-approval workflow is missing'
grep -Fq "runs-on: ${RUNS_ON_UNTRUSTED_LIGHT}" "$WORKFLOW" ||
  fail 'the supply-chain scan does not use the credential-free validation profile'
grep -Fq 'EXPECTED_SUPPLYCHAIN: 47a53e3035dbbd040f3249bd2ac858617a7c8fd7' \
  "$WORKFLOW" || fail 'sealed Supplychain revision changed without review'
grep -Fq 'Candidate files are scanned as data only' "$WORKFLOW" ||
  fail 'candidate-as-data boundary is undocumented'
if grep -Fq -- '--osv-offline' "$WORKFLOW"; then
  fail 'workflow requests an incomplete ecosystem-specific offline database'
fi

# infra#1630: the scan takes the IOC and OSM data from the mounted
# advisory bundle, verified against its manifest and at most 24 hours old,
# and keeps OSV live.
grep -Fq 'ADVISORIES: /opt/supplychain/advisories' "$WORKFLOW" ||
  fail 'the scan does not verify the mounted advisory bundle'
grep -Fq 'MAX_AGE_SECONDS: "86400"' "$WORKFLOW" ||
  fail 'the advisory bundle has no 24-hour fail-closed age'
# shellcheck disable=SC2016 # Match the workflow expression literally.
grep -Fq 'SUPPLYCHAIN_DATA_DIR: ${{ steps.advisories.outputs.data_dir }}' "$WORKFLOW" ||
  fail 'the scan does not read the verified IOC and OSM data'
if grep -Fq 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY' "$WORKFLOW"; then
  fail 'Codewire keeps OSV live; the scan must not read the bundle databases'
fi
# A merge-queue batch is scanned like a pull request (infra#2599): on its push,
# against the main commit it was built on, with that commit's policy only.
grep -Fxq "    branches: [main, 'mq/**']" "$WORKFLOW" ||
  fail 'a merge-queue batch push does not run the supply-chain scan'
# shellcheck disable=SC2016 # Match the workflow's literal text.
grep -Fq 'base="$(git merge-base HEAD refs/remotes/origin/main)"' "$WORKFLOW" ||
  fail 'a merge-queue batch is not scanned against the main commit it was built on'
# shellcheck disable=SC2016 # Match the workflow's literal text.
[[ "$(grep -cF 'ref: ${{ steps.batch.outputs.base_sha || steps.selection.outputs.base_sha }}' "$WORKFLOW")" == 1 ]] ||
  fail "the protected policy base is not a merge-queue batch's main commit"
# shellcheck disable=SC2016 # Match the workflow's literal text.
[[ "$(grep -cF 'BASE_SHA: ${{ steps.batch.outputs.base_sha || steps.selection.outputs.base_sha }}' "$WORKFLOW")" == 6 ]] ||
  fail "the history-fetch, content, nix-pin, workspace-pin, stamp-verification and sealed scans do not check the batch's protected policy base"
# The private-content scan and stamp verification run for a batch too, over its
# merge base to its head, with the squash messages the queue made.
[[ "$(grep -cFx "        if: forgejo.event_name == 'pull_request_target' || steps.selection.outputs.batch == 'true'" "$WORKFLOW")" == 4 ]] ||
  fail "a merge-queue batch lands without the private-content scan or policy stamp check"
# shellcheck disable=SC2016 # Match the workflow's literal text.
grep -Fq 'git log --format=%B "$BASE_SHA..$HEAD_SHA" >"$text"' "$WORKFLOW" ||
  fail "a merge-queue batch's squash messages are not scanned for private content"
# shellcheck disable=SC2016 # Match the workflow's literal text.
grep -Fq 'if [[ "$EVENT_NAME" == pull_request_target || "$BATCH" == true ]]; then' "$WORKFLOW" ||
  fail "a merge-queue batch's scan reads policy from the batch instead of the protected base"
verifier="$FIXTURE/advisory-verifier.py"
awk '/^          python3 -I - "\$ADVISORIES"/ { capture = 1; next }
     capture && /^          PY$/ { exit }
     capture { sub(/^          /, ""); print }' "$WORKFLOW" >"$verifier"
python3 -I - "$verifier" "$FIXTURE/advisories" <<'PY' ||
import datetime, hashlib, json, subprocess, sys
from pathlib import Path

verifier, root = Path(sys.argv[1]).read_text(), Path(sys.argv[2])


def bundle(age):
    for path in sorted(root.rglob("*"), reverse=True):
        path.unlink() if path.is_file() else path.rmdir()
    files = {f"osv-scanner/{name}/all.zip": name.encode() for name in ("crates.io", "Go", "npm", "PyPI")}
    files.update({"data/iocs/manifest.json": b"{}", "data/osm-cache.json": b'{"entries": [1]}'})
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    built = datetime.datetime.now(datetime.timezone.utc) - age
    (root / "manifest.json").write_text(json.dumps({"schema": 1, "built_at": built.isoformat(), "files": [
        {"path": name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)} for name, data in files.items()]}))


def verify():
    data = root.parent / "data"
    data.mkdir(exist_ok=True)
    return subprocess.run([sys.executable, "-I", "-", str(root), "86400", str(data)], input=verifier,
                          capture_output=True, text=True, timeout=300), data


bundle(datetime.timedelta(minutes=5))
result, data = verify()
assert result.returncode == 0, result.stderr
assert "advisory bundle receipt" in result.stdout and (data / "osm-cache.json").is_file()
bundle(datetime.timedelta(hours=25))
assert verify()[0].returncode == 65, "a stale bundle passed"
bundle(datetime.timedelta(minutes=5))
(root / "data/osm-cache.json").write_bytes(b"tampered")
assert verify()[0].returncode == 65, "an altered bundle passed"
PY
  fail 'the advisory bundle check does not pass a fresh bundle and refuse a stale or altered one'

for input in \
  '.supplychain/source-policy.json' \
  '.gitleaks.toml' \
  '.supplychain/bun-baseline.json'; do
  [[ -f "$ROOT/$input" && ! -L "$ROOT/$input" ]] ||
    fail "canonical source-approval input is not a regular file: $input"
  git -C "$ROOT" ls-files --error-unmatch "$input" >/dev/null ||
    fail "canonical source-approval input is not tracked: $input"
  grep -Fq "\$GITHUB_WORKSPACE/.source-approval-base/$input" "$WORKFLOW" ||
    fail "protected base does not own $input"
done
# shellcheck disable=SC2016 # Match the workflow's literal shell expression.
grep -Fq '[[ -f "$source" && ! -L "$source" ]]' "$WORKFLOW" ||
  fail 'trusted policy inputs do not reject symlinks and missing files'
# shellcheck disable=SC2016 # Match the workflow's literal argument.
grep -Fq -- '--source-policy="$source_policy"' "$WORKFLOW" ||
  fail 'source policy is not passed explicitly'
# shellcheck disable=SC2016 # Match the workflow's literal argument.
grep -Fq -- '--gitleaks-config="$gitleaks_config"' "$WORKFLOW" ||
  fail 'reviewed Gitleaks policy is not passed explicitly'
# shellcheck disable=SC2016 # Match the workflow's literal argument.
grep -Fq -- '--baseline="$bun_baseline"' "$WORKFLOW" ||
  fail 'reviewed Bun baseline is not passed explicitly'
readonly INSTALL_COMMAND=install
if grep -Eq "npm (ci|${INSTALL_COMMAND})|bun ${INSTALL_COMMAND}|cargo (build|run|test)|docker (build|run)" \
    "$WORKFLOW"; then
  fail 'the supply-chain scan executes a candidate build or dependency installer'
fi

command -v gitleaks >/dev/null || fail 'gitleaks is required for source-approval policy fixtures'
command -v jq >/dev/null || fail 'jq is required for source-approval policy fixtures'

old_config="$FIXTURE/old-gitleaks.toml"
# These two exceptions are deliberately the terminal policy blocks. Adding a
# later allowlist requires updating this old-policy boundary explicitly.
awk '
  /^\[\[allowlists\]\]$/ { pending = $0; next }
  /description = "Explicit disposable stock OpenSSH fixtures for bounded SSH import; never account keys"/ { exit }
  { if (pending != "") { print pending; pending = "" }; print }
' "$GITLEAKS_CONFIG" >"$old_config"
grep -Fq 'Codewire Kind support manifest embeds a disposable EC private-key fixture' "$old_config" ||
  fail 'old-policy fixture lost the protected-base allowlists'
if grep -Fq 'Explicit disposable stock OpenSSH fixtures' "$old_config"; then
  fail 'old-policy fixture retained the new SSH exception'
fi

positive="$FIXTURE/positive"
negative="$FIXTURE/negative"
mkdir -p "$positive/crates/codewire-protected-store/src/ssh_material/fixtures" \
  "$negative/crates/codewire-protected-store/src/ssh_material/fixtures"
private_key_label='PRIVATE KEY'
openssh_key_label="OPENSSH $private_key_label"
openssh_begin="-----BEGIN $openssh_key_label-----"
openssh_end="-----END $openssh_key_label-----"
armor="$(printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
  "$openssh_begin" \
  U1lOVEhFVElDLUZJWFRVUkUtTk9ULUEtS0VZ \
  LVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  WVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  WVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  WVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  WVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  "$openssh_end")"
armor+=$'\n'
positive_names=(
  ed25519-aes128-ctr.openssh
  ed25519-aes192-ctr.openssh
  ed25519-aes256-ctr.openssh
  rsa-1024.openssh
  rsa-2048.openssh
  rsa-2048-encrypted.openssh
  rsa-3072.openssh
  rsa-3072-encrypted.openssh
  rsa-4096.openssh
  rsa-4096-encrypted.openssh
  rsa-8192.openssh
  rsa-8192-encrypted.openssh
  ecdsa.openssh
)
for name in "${positive_names[@]}"; do
  printf '%s' "$armor" >"$positive/crates/codewire-protected-store/src/ssh_material/fixtures/$name"
done
printf '    assert!(actual.starts_with(b"%s\\n"));\n' "$openssh_begin" \
  >"$positive/crates/codewire-protected-store/src/ssh_material/tests.rs"
printf '    assert!(actual.ends_with(b"\\n%s\\n"));\n' "$openssh_end" \
  >>"$positive/crates/codewire-protected-store/src/ssh_material/tests.rs"
printf '%s\n' \
  "    assert!(!actual.contains(&b'\\r'));" \
  >>"$positive/crates/codewire-protected-store/src/ssh_material/tests.rs"

run_scan() {
  local config="$1" tree="$2" report="$3" expected_status="$4" status
  set +e
  gitleaks dir --no-banner --redact --exit-code 23 --config "$config" \
    --report-format json --report-path "$report" "$tree" \
    >"$report.log" 2>&1
  status=$?
  set -e
  [ "$status" -eq "$expected_status" ] || {
    sed -n '1,80p' "$report.log" >&2
    fail "gitleaks status $status, want $expected_status for $(basename "$report")"
  }
}

run_scan "$old_config" "$positive" "$FIXTURE/old-positive.json" 23
jq -e '
  (unique_by(.Fingerprint)) as $findings
  | ($findings | length) == 14
    and ($findings | all(.[]; .RuleID == "private-key"))
' "$FIXTURE/old-positive.json" >/dev/null || {
  fail 'old protected-base policy did not report exactly 14 private-key findings'
}

run_scan "$GITLEAKS_CONFIG" "$positive" "$FIXTURE/new-positive.json" 0
jq -e 'length == 0' "$FIXTURE/new-positive.json" >/dev/null ||
  fail 'new policy did not allow exactly the reviewed synthetic fixtures'

printf '%s' "$armor" \
  >"$negative/crates/codewire-protected-store/src/ssh_material/fixtures/unrelated.openssh"
printf '%s' "$armor" \
  >"$negative/crates/codewire-protected-store/src/ssh_material/fixtures/rsa-2048-copy.openssh"
printf '    assert!(actual.starts_with(b"%s\\nchanged"));\n' "$openssh_begin" \
  >"$negative/crates/codewire-protected-store/src/ssh_material/tests.rs"
printf '    assert!(actual.ends_with(b"\\n%s\\n"));\n' "$openssh_end" \
  >>"$negative/crates/codewire-protected-store/src/ssh_material/tests.rs"
printf '%s\n' "    assert!(!actual.contains(&b'\\r'));" \
  >>"$negative/crates/codewire-protected-store/src/ssh_material/tests.rs"
non_openssh_label="RSA $private_key_label"
printf '%s\n' "-----BEGIN $non_openssh_label-----" \
  U1lOVEhFVElDLUZJWFRVUkUtTk9ULUEtS0VZ \
  LVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  WVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  WVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  WVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  WVNZTlRIRVRJQy1GSVhUVVJFLU5PVC1BLUtF \
  "-----END $non_openssh_label-----" \
  >"$negative/crates/codewire-protected-store/src/ssh_material/fixtures/ecdsa.openssh"
printf -v generic_value '%s' a B 3 d E 5 f G 7 h J 9 k L 2 m N 4 p Q 6 r S 8
printf 'api_key = "%s"\n' "$generic_value" \
  >"$negative/crates/codewire-protected-store/src/ssh_material/fixtures/rsa-2048.openssh"

run_scan "$GITLEAKS_CONFIG" "$negative" "$FIXTURE/new-negative.json" 23
jq -e '
  (unique_by(.Fingerprint)) as $findings
  | ($findings | length) == 5
    and ([$findings[] | select(.RuleID == "private-key")] | length == 4)
    and ([$findings[] | select(.RuleID == "generic-api-key")] | length == 1)
' "$FIXTURE/new-negative.json" >/dev/null || {
  jq -r 'group_by(.RuleID)[] | "\(.[0].RuleID): \(length)"' \
    "$FIXTURE/new-negative.json" >&2
  jq -r 'unique_by(.Fingerprint) | group_by(.RuleID)[] | "unique \(.[0].RuleID): \(length)"' \
    "$FIXTURE/new-negative.json" >&2
  fail 'scoped policy hid an unrelated path, near miss, altered armor, key format, or other rule'
}

# #3991: the scan refuses any scanner configuration in the scanned tree, so a
# candidate cannot carry its own osv-scanner or zizmor ignores. The guard runs
# as written in the workflow, against one tree per case.
guard="$FIXTURE/scanner-config-guard.sh"
sed -n '/# BEGIN scanner-configuration guard/,/# END scanner-configuration guard/p' "$WORKFLOW" |
  sed 's/^          //' >"$guard"
[[ "$(grep -c . "$guard")" -gt 5 ]] || fail 'scanner-configuration guard is missing from the scan step'
guard_exit() { # TREE
  (cd "$1" && bash -euo pipefail "$guard" >/dev/null 2>&1) && echo 0 || echo "$?"
}
scanner_tree() { # NAME, then files to create beneath it
  local tree="$FIXTURE/scanner-$1" path
  shift
  mkdir -p "$tree/.git" "$tree/src"
  printf 'fn main() {}\n' >"$tree/src/main.rs"
  for path in "$@"; do
    mkdir -p "$(dirname "$tree/$path")"
    printf '[[IgnoredVulns]]\nid = "RUSTSEC-2021-0003"\n' >"$tree/$path"
  done
  printf '%s' "$tree"
}
[[ "$(guard_exit "$(scanner_tree clean)")" == 0 ]] ||
  fail 'the scanner-configuration guard refused a clean tree'
[[ "$(guard_exit "$(scanner_tree git-internal .git/osv-scanner.toml)")" == 0 ]] ||
  fail 'the scanner-configuration guard looked inside .git'
for case in osv-scanner.toml crates/nested/osv-scanner.toml .github/zizmor.yml zizmor.yaml .zizmor.yml; do
  name="$(printf '%s' "$case" | tr '/.' '--')"
  [[ "$(guard_exit "$(scanner_tree "$name" "$case")")" == 65 ]] ||
    fail "the scanner-configuration guard admitted $case"
done
linked="$(scanner_tree linked)"
ln -s src/main.rs "$linked/osv-scanner.toml"
[[ "$(guard_exit "$linked")" == 65 ]] ||
  fail 'the scanner-configuration guard admitted a symbolic link'
[[ "$(guard_exit "$(scanner_tree deep a/b/c/d/e/osv-scanner.toml)")" == 65 ]] ||
  fail 'the scanner-configuration guard admitted a deeply nested osv-scanner.toml'

# Gitleaks honours an in-file allow marker, so the guard also refuses any file
# that carries one, in any case and at any depth (#3991). The marker is put
# together here, so that neither this file nor the workflow carries it.
marker="gitleaks"":allow"
upper_marker="GITLEAKS"":ALLOW"
if grep -r -i -l -a -e 'gitleaks[:]allow' "$WORKFLOW" "${BASH_SOURCE[0]}" >/dev/null; then
  fail 'the workflow or this test carries the allow marker and would refuse itself'
fi
guard_output() { # TREE
  (cd "$1" && { bash -euo pipefail "$guard" >/dev/null; } 2>&1) || true
}
marked_tree() { # NAME MARKER PATH
  local tree
  tree="$(scanner_tree "$1")"
  mkdir -p "$(dirname "$tree/$3")"
  printf 'token = "not-a-secret"  # %s\n' "$2" >"$tree/$3"
  printf '%s' "$tree"
}
for case in "lower:$marker:config.py" "upper:$upper_marker:config.py" "nested:$marker:a/b/c/settings.env"; do
  IFS=: read -r name first second path <<<"$case"
  tree="$(marked_tree "marker-$name" "$first:$second" "$path")"
  [[ "$(guard_exit "$tree")" == 65 ]] || fail "the guard admitted an allow marker ($name)"
  grep -Fq "./$path" <<<"$(guard_output "$tree")" ||
    fail "the guard did not name the file that carries the allow marker ($name)"
done
git_internal="$(scanner_tree marker-git-internal)"
printf '# %s\n' "$marker" >"$git_internal/.git/description"
[[ "$(guard_exit "$git_internal")" == 0 ]] ||
  fail 'the allow-marker guard looked inside .git'
unreadable="$(scanner_tree marker-unreadable)"
printf 'data\n' >"$unreadable/src/locked.txt"
chmod 000 "$unreadable/src/locked.txt"
if [[ -r "$unreadable/src/locked.txt" ]]; then
  : # Running as root, where every file is readable.
else
  [[ "$(guard_exit "$unreadable")" != 0 ]] ||
    fail 'the allow-marker guard passed a tree it could not read'
fi
chmod 600 "$unreadable/src/locked.txt"

# #3991, the scanners themselves. The guard is the first layer. These cases run
# the sealed scanner with the guard out of the way, on a tree a candidate
# could send:
#   - osv-scanner.toml files, at the root and nested, that ignore a real
#     advisory (RUSTSEC-2021-0003, smallvec 1.6.0). The sealed revision must
#     still report it for both lock files, because it gives osv-scanner an
#     empty configuration of its own.
#   - a token beside an allow marker. The sealed revision reports it,
#     because it tells Gitleaks to ignore the marker; a Gitleaks that reads
#     the marker does not.
# Everything is offline: the advisory database is one record written here.
# The Nix pin's proof (#5399): the protected base's own tool, key and
# fingerprint prove the candidate's nix/ offline; the candidate's code never
# runs. Run the step itself over trees built from this checkout's real pin.
nix_step="$FIXTURE/nix-pin-step.sh"
awk '/^      - name: Prove the Nix pin against the signed release$/ { found = 1; next }
     found && /^        run: \|$/ { capture = 1; next }
     capture && /^      - name:/ { exit }
     capture { sub(/^          /, ""); print }' "$WORKFLOW" >"$nix_step"
# shellcheck disable=SC2016 # Match the step's own text literally.
grep -Fxq 'python3 -I -B "$tool" verify --base "$base" --candidate "$GITHUB_WORKSPACE/candidate" "${history_args[@]}"' "$nix_step" ||
  fail 'the Nix pin is not proved by the protected base tool over the candidate as data'
nix_tree() {
  mkdir -p "$1/nix" "$1/apps/cli" "$1/scripts/ci/release"
  cp "$ROOT/apps/cli/GPG_PUBLIC_KEY.asc" "$1/apps/cli/"
  cp "$ROOT/scripts/ci/release/nix_release_pin.py" "$ROOT/scripts/ci/release/cw_release.py" \
    "$ROOT/scripts/ci/release/cw_release_r2.py" "$1/scripts/ci/release/"
  cp "$ROOT/nix/release.json" "$ROOT/nix/SHA256SUMS" "$ROOT/nix/SHA256SUMS.asc" "$1/nix/"
}
nix_proof() { # WORKSPACE: run the step with that workspace; prints its exit status
  local status=0
  (cd "$1" && GITHUB_WORKSPACE="$1" bash -euo pipefail "$nix_step") >"$1.out" 2>&1 || status=$?
  printf '%s' "$status"
}
ws="$FIXTURE/nix-proved"
nix_tree "$ws/.source-approval-base"
nix_tree "$ws/candidate"
rm "$ws/.source-approval-base/nix/SHA256SUMS" "$ws/.source-approval-base/nix/SHA256SUMS.asc"
[[ "$(nix_proof "$ws")" == 0 ]] && grep -Fq 'proved against its signed SHA256SUMS' "$ws.out" ||
  fail "a signed pin was not proved: $(cat "$ws.out")"
ws="$FIXTURE/nix-same"
nix_tree "$ws/.source-approval-base"
nix_tree "$ws/candidate"
[[ "$(nix_proof "$ws")" == 0 ]] && grep -Fq "nothing to prove" "$ws.out" ||
  fail "the base's own pin was not skipped: $(cat "$ws.out")"
# A tampered pin is refused even when the candidate's own tool would pass it.
ws="$FIXTURE/nix-tampered"
nix_tree "$ws/.source-approval-base"
nix_tree "$ws/candidate"
python3 - "$ws/candidate/nix/release.json" <<'PY'
import json, sys
pin = json.load(open(sys.argv[1]))
digest = pin["targets"]["x86_64-linux"]["sha256"]
pin["targets"]["x86_64-linux"]["sha256"] = ("0" if digest[0] != "0" else "1") + digest[1:]
open(sys.argv[1], "w").write(json.dumps(pin, indent=2) + "\n")
PY
printf 'import sys\nsys.exit(0)\n' >"$ws/candidate/scripts/ci/release/nix_release_pin.py"
[[ "$(nix_proof "$ws")" == 1 ]] && grep -Fq 'x86_64-linux:' "$ws.out" ||
  fail "a tampered pin was not refused by the base tool: $(cat "$ws.out")"
ws="$FIXTURE/nix-no-tool"
nix_tree "$ws/.source-approval-base"
nix_tree "$ws/candidate"
ln -sf /bin/true "$ws/.source-approval-base/scripts/ci/release/nix_release_pin.py"
[[ "$(nix_proof "$ws")" == 65 ]] || fail 'a base tool that is not a regular file was run'

# On pull_request_target, a PR branched before a nix-pin bump that did not touch
# nix/ passes; on push (merge-queue/main), the full monotonic check still runs.
ws="$FIXTURE/nix-stale-pr"
nix_tree "$ws/.source-approval-base"
nix_tree "$ws/candidate"
mkdir -p "$ws/.content-scan"
git -C "$ws/.content-scan" init -q -b main
mkdir -p "$ws/.content-scan/nix"
cp "$ROOT/nix/release.json" "$ROOT/nix/SHA256SUMS" "$ROOT/nix/SHA256SUMS.asc" "$ws/.content-scan/nix/"
python3 - "$ws/.content-scan/nix/release.json" <<'PY'
import json, sys
pin = json.load(open(sys.argv[1]))
pin["release_tag"] = "v0.4.1"
open(sys.argv[1], "w").write(json.dumps(pin, indent=2) + "\n")
PY
cp "$ws/.content-scan/nix/release.json" "$ws/candidate/nix/release.json"
printf 'base\n' >"$ws/.content-scan/README.md"
git -C "$ws/.content-scan" add -A
git -C "$ws/.content-scan" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -q -m 'seed old pin'
nix_mb_sha="$(git -C "$ws/.content-scan" rev-parse HEAD)"
cp "$ROOT/nix/release.json" "$ws/.content-scan/nix/release.json"
git -C "$ws/.content-scan" add -A
git -C "$ws/.content-scan" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -q -m 'bump nix pin'
nix_base_sha="$(git -C "$ws/.content-scan" rev-parse HEAD)"
git -C "$ws/.content-scan" checkout -q -b pr "$nix_mb_sha"
printf 'pr\n' >"$ws/.content-scan/README.md"
git -C "$ws/.content-scan" add README.md
git -C "$ws/.content-scan" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -q -m 'docs: unrelated'
nix_head_sha="$(git -C "$ws/.content-scan" rev-parse HEAD)"
nix_pr_status=0
(cd "$ws" && GITHUB_WORKSPACE="$ws" EVENT_NAME=pull_request_target BASE_SHA="$nix_base_sha" HEAD_SHA="$nix_head_sha" \
  bash -euo pipefail "$nix_step") >"$ws.pr.out" 2>&1 || nix_pr_status=$?
[[ "$nix_pr_status" == 0 ]] && grep -Fq 'unchanged from merge-base; nothing to prove' "$ws.pr.out" ||
  fail "an unrelated PR branched before a nix-pin bump failed: $(cat "$ws.pr.out")"
nix_push_status=0
(cd "$ws" && GITHUB_WORKSPACE="$ws" EVENT_NAME=push BASE_SHA="$nix_base_sha" HEAD_SHA="$nix_head_sha" \
  bash -euo pipefail "$nix_step") >"$ws.push.out" 2>&1 || nix_push_status=$?
[[ "$nix_push_status" == 1 ]] ||
  fail "a push event skipped the monotonic nix-pin check: $(cat "$ws.push.out")"

# Workspace and egress image pin proofs (#6990, #5425 Slice 3 Option 1):
# protected base verifies both pins offline as data without running candidate
# scripts or calling external registries (untrusted-light has no ghcr.io egress,
# Docker socket, or cosign binary). Every workspace pin change must also carry a
# valid offline Cosign Sigstore v0.3 bundle signed by protected base's support
# signing key.
ws_pin_step="$FIXTURE/ws-pin-step.sh"
awk '/^      - name: Prove the workspace image pin from protected base$/ { found = 1; next }
     found && /^        run: \|$/ { capture = 1; next }
     capture && /^      - name:/ { exit }
     capture { sub(/^          /, ""); print }' "$WORKFLOW" >"$ws_pin_step"
[[ -s "$ws_pin_step" ]] || fail 'missing workspace image pin proof step in source-approval.yml'
if grep -Eq 'urllib|ghcr\.io|WORKSPACE_PIN_REGISTRY|curl|cosign' "$ws_pin_step"; then
  fail 'workspace image pin proof step in source-approval.yml must stay offline (untrusted-light has no ghcr.io egress or cosign binary)'
fi
grep -Fq 'codewire-support-signing.pub' "$ws_pin_step" ||
  fail 'workspace image pin proof step does not load protected-base codewire-support-signing.pub'
grep -Fq 'verify-offline' "$ws_pin_step" ||
  fail 'workspace image pin proof step does not invoke workspace-image-pin.py verify-offline'
grep -Fq -- '--head-sha' "$ws_pin_step" ||
  fail 'workspace image pin proof step does not pass --head-sha for merge-base comparison'

# Protected-base CLI flag guard: on merge-queue batch pushes, Forgejo runs the
# candidate source-approval.yml against workspace-image-pin.py from protected
# base (origin/main). Verify every flag source-approval.yml passes to
# verify-offline is accepted by workspace-image-pin.py (and by origin/main's
# copy when origin/main is available), so cross-base flag drift fails fast here
# instead of bouncing a merge-queue batch.
python3 -I - "$ws_pin_step" "$ROOT/scripts/ci/images/workspace-image-pin.py" "$ROOT" "$FIXTURE/base-repo/scripts/ci/images/workspace-image-pin.py" <<'PY' ||
from pathlib import Path
import re
import subprocess
import sys

step_path, tool_path, repo_root, base_tmp = (
    Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]),
)
step_text = step_path.read_text(encoding="utf-8")
passed_flags = sorted(set(re.findall(r"(?<![A-Za-z0-9_-])(--[a-z][a-z0-9-]+)", step_text)))
assert passed_flags, "extracted no CLI flags from workspace image pin proof step"


def check_tool_accepts(script: Path, label: str) -> None:
    help_proc = subprocess.run(
        [sys.executable, "-I", "-B", str(script), "verify-offline", "--help"],
        capture_output=True, text=True, check=False,
    )
    assert help_proc.returncode == 0, f"{label} verify-offline --help failed: {help_proc.stderr}"
    accepted = set(re.findall(r"(?<![A-Za-z0-9_-])(--[a-z][a-z0-9-]+)", help_proc.stdout))
    missing = [flag for flag in passed_flags if flag not in accepted]
    assert not missing, (
        f"source-approval.yml passes unsupported flag(s) {missing} to {label} "
        "workspace-image-pin.py verify-offline; land the flag in workspace-image-pin.py "
        "on main first before wiring it in source-approval.yml"
    )


check_tool_accepts(tool_path, "working-tree")

# When origin/main is available in the repo, verify protected base also accepts
# every flag so a single-PR workflow+flag change cannot bounce the merge queue.
base_blob = subprocess.run(
    ["git", "-C", str(repo_root), "show", "origin/main:scripts/ci/images/workspace-image-pin.py"],
    capture_output=True, text=True, check=False,
)
if base_blob.returncode == 0 and base_blob.stdout:
    base_tmp.parent.mkdir(parents=True, exist_ok=True)
    base_tmp.write_text(base_blob.stdout, encoding="utf-8")
    check_tool_accepts(base_tmp, "origin/main")
PY
  fail 'protected-base workspace-image-pin.py CLI flag guard failed'

egress_pin_step="$FIXTURE/egress-pin-step.sh"
awk '/^      - name: Prove the cw-egress image pin layout from protected base$/ { found = 1; next }
     found && /^        run: \|$/ { capture = 1; next }
     capture && /^      - name:/ { exit }
     capture { sub(/^          /, ""); print }' "$WORKFLOW" >"$egress_pin_step"
[[ -s "$egress_pin_step" ]] || fail 'missing egress image pin proof step in source-approval.yml'

metal_worker_pin_step="$FIXTURE/metal-worker-pin-step.sh"
awk '/^      - name: Prove the cw-metal-worker image pin layout from protected base$/ { found = 1; next }
     found && /^        run: \|$/ { capture = 1; next }
     capture && /^      - name:/ { exit }
     capture { sub(/^          /, ""); print }' "$WORKFLOW" >"$metal_worker_pin_step"
[[ -s "$metal_worker_pin_step" ]] || fail 'missing metal-worker image pin proof step in source-approval.yml'

ws_same="$FIXTURE/ws-pin-same"
mkdir -p "$ws_same/.source-approval-base/crates/codewire-workspace-image/src" \
         "$ws_same/.source-approval-base/scripts/ci/images" \
         "$ws_same/.source-approval-base/scripts/ci/trust" \
         "$ws_same/candidate/crates/codewire-workspace-image/src" \
         "$ws_same/candidate/scripts/ci/trust"
cp "$ROOT/crates/codewire-workspace-image/src/pin.rs" "$ws_same/.source-approval-base/crates/codewire-workspace-image/src/pin.rs"
cp "$ROOT/crates/codewire-workspace-image/src/pin.rs" "$ws_same/candidate/crates/codewire-workspace-image/src/pin.rs"
cp "$ROOT/scripts/ci/images/workspace-image-pin.py" "$ws_same/.source-approval-base/scripts/ci/images/workspace-image-pin.py"
cp "$ROOT/scripts/ci/trust/codewire-support-signing.pub" "$ws_same/.source-approval-base/scripts/ci/trust/codewire-support-signing.pub"
cp "$ROOT/scripts/ci/trust/codewire-support-signing.pub" "$ws_same/candidate/scripts/ci/trust/codewire-support-signing.pub"
(cd "$ws_same" && GITHUB_WORKSPACE="$ws_same" bash -euo pipefail "$ws_pin_step") >"$ws_same.out" 2>&1 ||
  fail "unchanged workspace pin was not skipped: $(cat "$ws_same.out")"
grep -Fq 'unchanged from base' "$ws_same.out" || fail "unexpected unchanged workspace pin output: $(cat "$ws_same.out")"

python3 -I - "$ws_pin_step" "$ROOT/scripts/ci/images/workspace-image-pin.py" "$FIXTURE/ws-pin-offline" <<'PY' ||
import base64
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

step_path, tool_src, root = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
spec = importlib.util.spec_from_file_location("ws_pin_test_tool", tool_src)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

OLD_DIGEST = "sha256:" + "a" * 64
NEW_DIGEST = "sha256:" + "b" * 64
OTHER_DIGEST = "sha256:" + "c" * 64


def git(repo: Path, *args: str) -> str:
    res = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True)
    return res.stdout.strip()


def commit_all(repo: Path, message: str) -> str:
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def make_ec_keypair(key_dir: Path, name: str) -> tuple[Path, Path]:
    key_dir.mkdir(parents=True, exist_ok=True)
    priv = key_dir / f"{name}.key"
    pub = key_dir / f"{name}.pub"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True, capture_output=True,
    )
    return priv, pub


def sign_sigstore_bundle(
    priv: Path,
    pub: Path,
    digest: str,
    source_sha: str,
    *,
    family: str = "workspace",
    verified: str = "main-ci",
    hint_pub: Path | None = None,
    tamper_sig: bool = False,
) -> bytes:
    statement = {
        "_type": mod.INTOTO_STATEMENT_TYPE,
        "subject": [{
            "digest": {"sha256": digest.removeprefix("sha256:")},
            "annotations": {
                "dev.codewire.image-family": family,
                "dev.codewire.source-sha": source_sha,
                "dev.codewire.verified": verified,
            },
        }],
        "predicateType": mod.COSIGN_SIGN_PREDICATE_TYPE,
        "predicate": {},
    }
    payload_bytes = json.dumps(statement, separators=(",", ":")).encode("utf-8")
    pae = mod.dsse_pae(mod.DSSE_PAYLOAD_TYPE, payload_bytes)
    pae_file = priv.parent / "pae.tmp"
    sig_file = priv.parent / "sig.tmp"
    pae_file.write_bytes(pae)
    subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(priv), "-out", str(sig_file), str(pae_file)],
        check=True, capture_output=True,
    )
    sig_bytes = bytearray(sig_file.read_bytes())
    if tamper_sig:
        sig_bytes[-1] ^= 0x01
    bundle = {
        "mediaType": mod.SIGSTORE_BUNDLE_MEDIA_TYPE,
        "verificationMaterial": {
            "publicKey": {"hint": mod.public_key_hint(hint_pub or pub)},
        },
        "dsseEnvelope": {
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "payloadType": mod.DSSE_PAYLOAD_TYPE,
            "signatures": [{"sig": base64.b64encode(bytes(sig_bytes)).decode("ascii")}],
        },
    }
    return (json.dumps(bundle, indent=2, sort_keys=True) + "\n").encode("utf-8")


def render_pin(repo: Path, digest: str, source_sha: str, previous: list[str],
               *, platforms=None, inputs_override=None, agents_override=None) -> str:
    pin = mod.validate({
        "digest": digest,
        "platforms": list(mod.RELEASE_PLATFORMS if platforms is None else platforms),
        "source_sha": source_sha,
        "inputs_sha256": inputs_override or mod.inputs_sha256(repo, source_sha),
        "agents": dict(sorted((agents_override or mod.agent_versions(repo, source_sha)).items())),
        "previous_digests": previous,
    })
    return mod.render(pin)


keys_dir = root / "keys"
base_priv, base_pub = make_ec_keypair(keys_dir, "support-base")
other_priv, other_pub = make_ec_keypair(keys_dir, "attacker")

history = root / "history"
history.mkdir(parents=True, exist_ok=True)
git(history, "init", "-q", "-b", "main")
(history / "images/base").mkdir(parents=True)
(history / "images/workspace").mkdir(parents=True)
(history / "images/base/apt").write_text("base-v1\n", encoding="utf-8")
(history / "images/workspace/Dockerfile").write_text(
    "".join(f"RUN npm install -g {pkg}@1.0.0\n" for pkg in mod.AGENT_PACKAGES.values()),
    encoding="utf-8",
)
c1 = commit_all(history, "initial workspace definition")

(history / "images/workspace/Dockerfile").write_text(
    "".join(f"RUN npm install -g {pkg}@2.0.0\n" for pkg in mod.AGENT_PACKAGES.values()),
    encoding="utf-8",
)
base_sha = commit_all(history, "update workspace agents")

git(history, "checkout", "-q", "-b", "side", c1)
(history / "images/workspace/Dockerfile").write_text(
    "".join(f"RUN npm install -g {pkg}@3.0.0\n" for pkg in mod.AGENT_PACKAGES.values()),
    encoding="utf-8",
)
side_sha = commit_all(history, "unrelated branch workspace change")
git(history, "checkout", "-q", "main")

base_pin_text = render_pin(history, OLD_DIGEST, c1, [])
base_bundle_bytes = sign_sigstore_bundle(base_priv, base_pub, OLD_DIGEST, c1)
valid_cand_text = render_pin(history, NEW_DIGEST, base_sha, [OLD_DIGEST])
valid_cand_bundle = sign_sigstore_bundle(base_priv, base_pub, NEW_DIGEST, base_sha)


def run_step(
    name: str,
    cand_text: str | None,
    cand_bundle: bytes | None,
    *,
    base_text: str | None = None,
    base_bundle: bytes | None = None,
    cand_pub: Path | None = None,
    symlink_cand_pin: bool = False,
    symlink_cand_bundle: bool = False,
    symlink_tool: bool = False,
    symlink_pub: bool = False,
    history_src: Path | None = None,
    base_sha_env: str | None = None,
    head_sha_env: str | None = None,
) -> subprocess.CompletedProcess[str]:
    ws = root / name
    if ws.exists():
        shutil.rmtree(ws)
    (ws / ".source-approval-base/crates/codewire-workspace-image/src").mkdir(parents=True)
    (ws / ".source-approval-base/scripts/ci/images").mkdir(parents=True)
    (ws / ".source-approval-base/scripts/ci/trust").mkdir(parents=True)
    (ws / "candidate/crates/codewire-workspace-image/src").mkdir(parents=True)
    (ws / "candidate/scripts/ci/images").mkdir(parents=True)
    (ws / "candidate/scripts/ci/trust").mkdir(parents=True)
    shutil.copytree(history_src or history, ws / ".content-scan")

    (ws / ".source-approval-base" / mod.PIN).write_text(
        base_pin_text if base_text is None else base_text, encoding="utf-8",
    )
    if base_bundle is not None:
        (ws / ".source-approval-base" / mod.PIN_BUNDLE).write_bytes(base_bundle)
    tool_dst = ws / ".source-approval-base/scripts/ci/images/workspace-image-pin.py"
    if symlink_tool:
        tool_dst.symlink_to("/bin/true")
    else:
        shutil.copy2(tool_src, tool_dst)
    pub_dst = ws / ".source-approval-base" / mod.SUPPORT_PUBLIC_KEY
    if symlink_pub:
        pub_dst.symlink_to(base_pub)
    else:
        shutil.copy2(base_pub, pub_dst)
    shutil.copy2(cand_pub or base_pub, ws / "candidate" / mod.SUPPORT_PUBLIC_KEY)
    # Candidate's own script must never execute.
    (ws / "candidate/scripts/ci/images/workspace-image-pin.py").write_text(
        "raise SystemExit('candidate script ran')\n", encoding="utf-8",
    )
    cand_pin_dst = ws / "candidate" / mod.PIN
    if symlink_cand_pin:
        (ws / "alt-pin.rs").write_text(cand_text or valid_cand_text, encoding="utf-8")
        cand_pin_dst.symlink_to(ws / "alt-pin.rs")
    elif cand_text is not None:
        cand_pin_dst.write_text(cand_text, encoding="utf-8")
    cand_bundle_dst = ws / "candidate" / mod.PIN_BUNDLE
    if symlink_cand_bundle:
        (ws / "alt-bundle.json").write_bytes(cand_bundle or valid_cand_bundle)
        cand_bundle_dst.symlink_to(ws / "alt-bundle.json")
    elif cand_bundle is not None:
        cand_bundle_dst.write_bytes(cand_bundle)

    env = dict(os.environ)
    env["GITHUB_WORKSPACE"] = str(ws)
    env["BASE_SHA"] = base_sha_env or base_sha
    if head_sha_env is not None:
        env["HEAD_SHA"] = head_sha_env
    return subprocess.run(
        ["bash", "-euo", "pipefail", str(step_path)],
        cwd=ws, env=env, capture_output=True, text=True,
    )


res = run_step("valid-rotation", valid_cand_text, valid_cand_bundle)
assert res.returncode == 0, f"valid changed pin failed ({res.returncode}): {res.stdout}{res.stderr}"
assert f"workspace image pin: proved {NEW_DIGEST} from {base_sha[:12]} (offline Cosign bundle verified)" in res.stdout, (
    f"unexpected output: {res.stdout!r}"
)

# Unsigned pin (missing pin.sigstore.json) is refused.
res = run_step("unsigned-missing-bundle", valid_cand_text, None)
assert res.returncode != 0 and "pin.sigstore.json is missing" in res.stderr, res.stderr

# Wrong key (both own hint and spoofed base hint) and tampered signature are refused.
wrong_key_bundle = sign_sigstore_bundle(other_priv, other_pub, NEW_DIGEST, base_sha)
res = run_step("wrong-key-hint", valid_cand_text, wrong_key_bundle)
assert res.returncode != 0 and "hint does not match" in res.stderr, res.stderr
spoofed_hint_bundle = sign_sigstore_bundle(other_priv, other_pub, NEW_DIGEST, base_sha, hint_pub=base_pub)
res = run_step("wrong-key-sig", valid_cand_text, spoofed_hint_bundle)
assert res.returncode != 0 and "cryptographic signature failed" in res.stderr, res.stderr
tampered_sig_bundle = sign_sigstore_bundle(base_priv, base_pub, NEW_DIGEST, base_sha, tamper_sig=True)
res = run_step("tampered-sig", valid_cand_text, tampered_sig_bundle)
assert res.returncode != 0 and "cryptographic signature failed" in res.stderr, res.stderr

# Replayed digest, wrong family, non-main-ci, wrong source, key swap, deleted bundle are refused.
res = run_step("wrong-digest-bundle", valid_cand_text, base_bundle_bytes)
assert res.returncode != 0 and "subject digest does not match" in res.stderr, res.stderr
res = run_step("wrong-family-bundle", valid_cand_text, sign_sigstore_bundle(base_priv, base_pub, NEW_DIGEST, base_sha, family="base"))
assert res.returncode != 0 and "image-family" in res.stderr, res.stderr
res = run_step("wrong-verified-bundle", valid_cand_text, sign_sigstore_bundle(base_priv, base_pub, NEW_DIGEST, base_sha, verified="local-dev"))
assert res.returncode != 0 and "not main-CI verified" in res.stderr, res.stderr
res = run_step("wrong-source-bundle", valid_cand_text, sign_sigstore_bundle(base_priv, base_pub, NEW_DIGEST, c1))
assert res.returncode != 0 and "source-sha" in res.stderr, res.stderr
res = run_step("swapped-pubkey", valid_cand_text, wrong_key_bundle, cand_pub=other_pub)
assert res.returncode != 0 and "may not also change scripts/ci/trust/codewire-support-signing.pub" in res.stderr, res.stderr
res = run_step("deleted-bundle", base_pin_text, None, base_bundle=base_bundle_bytes)
assert res.returncode != 0 and "pin.sigstore.json is missing" in res.stderr, res.stderr

# Structural and git-history checks still fail closed even with a valid signature.
res = run_step("single-platform", render_pin(history, NEW_DIGEST, base_sha, [OLD_DIGEST], platforms=["linux/amd64"]), valid_cand_bundle)
assert res.returncode != 0 and "does not serve linux/arm64" in res.stderr, res.stderr
res = run_step("bad-rotation", render_pin(history, NEW_DIGEST, base_sha, [OTHER_DIGEST]), valid_cand_bundle)
assert res.returncode != 0 and "previous digest did not rotate cleanly from base" in res.stderr, res.stderr
res = run_step("non-ancestor-source", render_pin(history, NEW_DIGEST, side_sha, [OLD_DIGEST]), sign_sigstore_bundle(base_priv, base_pub, NEW_DIGEST, side_sha))
assert res.returncode != 0 and "not an ancestor of protected base" in res.stderr, res.stderr
res = run_step("inputs-mismatch", render_pin(history, NEW_DIGEST, base_sha, [OLD_DIGEST], inputs_override="0" * 64), valid_cand_bundle)
assert res.returncode != 0 and "INPUTS_SHA256 mismatch" in res.stderr, res.stderr
bad_agents = dict(mod.agent_versions(history, base_sha))
bad_agents["codex"] = "9.9.9"
res = run_step("agents-mismatch", render_pin(history, NEW_DIGEST, base_sha, [OLD_DIGEST], agents_override=bad_agents), valid_cand_bundle)
assert res.returncode != 0 and "AGENT_VERSIONS mismatch" in res.stderr, res.stderr

# Symlinked candidate files and base inputs are refused.
res = run_step("symlink-cand-pin", valid_cand_text, valid_cand_bundle, symlink_cand_pin=True)
assert res.returncode != 0 and "missing or a symlink" in res.stderr, res.stderr
res = run_step("symlink-cand-bundle", valid_cand_text, valid_cand_bundle, symlink_cand_bundle=True)
assert res.returncode != 0 and "missing or a symlink" in res.stderr, res.stderr
res = run_step("symlink-tool", valid_cand_text, valid_cand_bundle, symlink_tool=True)
assert res.returncode == 65, f"symlinked base tool exited {res.returncode}, expected 65"
res = run_step("symlink-pub", valid_cand_text, valid_cand_bundle, symlink_pub=True)
assert res.returncode == 65, f"symlinked base pubkey exited {res.returncode}, expected 65"

# Stale-base PR after pin-bot rotates main: unrelated PR passes, while any PR
# that modifies pin.rs or pin.sigstore.json still fails closed.
stale_history = root / "stale-history"
shutil.copytree(history, stale_history)
(stale_history / "crates/codewire-workspace-image/src").mkdir(parents=True, exist_ok=True)
(stale_history / mod.PIN).write_text(base_pin_text, encoding="utf-8")
(stale_history / mod.PIN_BUNDLE).write_bytes(base_bundle_bytes)
old_main = commit_all(stale_history, "main with old pin")
git(stale_history, "checkout", "-q", "-b", "unrelated-pr", old_main)
(stale_history / "README.md").write_text("unrelated\n", encoding="utf-8")
unrelated_head = commit_all(stale_history, "docs: unrelated")
git(stale_history, "checkout", "-q", "main")
(stale_history / mod.PIN).write_text(valid_cand_text, encoding="utf-8")
(stale_history / mod.PIN_BUNDLE).write_bytes(valid_cand_bundle)
rotated_main = commit_all(stale_history, "chore: rotate workspace pin")

res = run_step(
    "stale-base-unrelated",
    base_pin_text,
    base_bundle_bytes,
    base_text=valid_cand_text,
    base_bundle=valid_cand_bundle,
    history_src=stale_history,
    base_sha_env=rotated_main,
    head_sha_env=unrelated_head,
)
assert res.returncode == 0 and "unchanged from base" in res.stdout, f"{res.stdout}{res.stderr}"

res = run_step(
    "stale-base-tampered",
    render_pin(stale_history, OTHER_DIGEST, base_sha, [OLD_DIGEST]),
    sign_sigstore_bundle(base_priv, base_pub, OTHER_DIGEST, base_sha),
    base_text=valid_cand_text,
    base_bundle=valid_cand_bundle,
    history_src=stale_history,
    base_sha_env=rotated_main,
    head_sha_env=unrelated_head,
)
assert res.returncode != 0 and "previous digest did not rotate cleanly from base" in res.stderr, res.stderr
PY
  fail 'workspace image pin offline proof cases failed'

eg_ws="$FIXTURE/egress-pin-test"
mkdir -p "$eg_ws/.source-approval-base/deployments/k8s/egress" \
         "$eg_ws/.source-approval-base/scripts/ci/images" \
         "$eg_ws/candidate/deployments/k8s/egress"
cp "$ROOT/deployments/k8s/egress/kustomization.yaml" "$eg_ws/.source-approval-base/deployments/k8s/egress/kustomization.yaml"
cp "$ROOT/scripts/ci/images/egress-image-pin.py" "$eg_ws/.source-approval-base/scripts/ci/images/egress-image-pin.py"
sed 's/sha256:[0-9a-f]\{64\}/sha256:0000000000000000000000000000000000000000000000000000000000000001/' \
  "$ROOT/deployments/k8s/egress/kustomization.yaml" >"$eg_ws/candidate/deployments/k8s/egress/kustomization.yaml"
(cd "$eg_ws" && GITHUB_WORKSPACE="$eg_ws" bash -euo pipefail "$egress_pin_step") >"$eg_ws.out" 2>&1 ||
  fail "valid egress pin layout was refused: $(cat "$eg_ws.out")"
grep -Fq 'layout proved' "$eg_ws.out" || fail "unexpected egress pin output: $(cat "$eg_ws.out")"
printf 'images:\n  - name: git.example.com/codewire/egress\n    newName: evil.example/egress\n    digest: sha256:0000000000000000000000000000000000000000000000000000000000000001\n' \
  >"$eg_ws/candidate/deployments/k8s/egress/kustomization.yaml"
if (cd "$eg_ws" && GITHUB_WORKSPACE="$eg_ws" bash -euo pipefail "$egress_pin_step") >"$eg_ws.bad.out" 2>&1; then
  fail 'egress pin with newName was accepted'
fi

mw_ws="$FIXTURE/metal-worker-pin-test"
mkdir -p "$mw_ws/.source-approval-base/deployments/k8s/metal-worker" \
         "$mw_ws/.source-approval-base/scripts/ci/images" \
         "$mw_ws/candidate/deployments/k8s/metal-worker"
cp "$ROOT/deployments/k8s/metal-worker/kustomization.yaml" "$mw_ws/.source-approval-base/deployments/k8s/metal-worker/kustomization.yaml"
cp "$ROOT/scripts/ci/images/egress-image-pin.py" "$mw_ws/.source-approval-base/scripts/ci/images/egress-image-pin.py"
cp "$ROOT/scripts/ci/images/metal-worker-image-pin.py" "$mw_ws/.source-approval-base/scripts/ci/images/metal-worker-image-pin.py"
sed 's/sha256:[0-9a-f]\{64\}/sha256:0000000000000000000000000000000000000000000000000000000000000001/' \
  "$ROOT/deployments/k8s/metal-worker/kustomization.yaml" >"$mw_ws/candidate/deployments/k8s/metal-worker/kustomization.yaml"
(cd "$mw_ws" && GITHUB_WORKSPACE="$mw_ws" bash -euo pipefail "$metal_worker_pin_step") >"$mw_ws.out" 2>&1 ||
  fail "valid metal-worker pin layout was refused: $(cat "$mw_ws.out")"
grep -Fq 'layout proved' "$mw_ws.out" || fail "unexpected metal-worker pin output: $(cat "$mw_ws.out")"
printf 'images:\n  - name: git.example.com/codewire/metal-worker\n    newName: evil.example/metal-worker\n    digest: sha256:0000000000000000000000000000000000000000000000000000000000000001\n' \
  >"$mw_ws/candidate/deployments/k8s/metal-worker/kustomization.yaml"
if (cd "$mw_ws" && GITHUB_WORKSPACE="$mw_ws" bash -euo pipefail "$metal_worker_pin_step") >"$mw_ws.bad.out" 2>&1; then
  fail 'metal-worker pin with newName was accepted'
fi

# #6802: source-approval.yml evaluates the candidate's .supplychain/source-policy.json
# ONLY when the candidate head (or every squash in an mq/ batch that changes it)
# carries a verified cw-security --workflow review stamp from codewire-review-bot=109.
# Unstamped PRs/batches must always evaluate strictly against main's policy, and
# the sealed supplychain scan step must never receive any Forgejo token.
grep -Fq 'WORKFLOW_REVIEWERS: codewire-review-bot=109' "$WORKFLOW" ||
  fail 'the policy-stamp check does not pin codewire-review-bot=109'
grep -Fxq '.supplychain/source-policy.json' "$ROOT/.forgejo/merge-queue-solo" ||
  fail '.supplychain/source-policy.json is not listed in .forgejo/merge-queue-solo'
# shellcheck disable=SC2016 # Match the workflow expression literally.
grep -Fq 'USE_CANDIDATE_SOURCE_POLICY: ${{ steps.policy_stamp.outputs.use_candidate_policy }}' "$WORKFLOW" ||
  fail 'the sealed scan step is not wired to steps.policy_stamp.outputs.use_candidate_policy'
scan_step="$FIXTURE/sealed-scan-step.yml"
awk '/^      - name: Run the sealed supply-chain scan$/ { capture = 1 }
     capture { print }' "$WORKFLOW" >"$scan_step"
if grep -Eq 'GITEA_TOKEN|GITHUB_TOKEN|github\.token|forgejo\.token|secrets\.' "$scan_step"; then
  fail 'the sealed supply-chain scan step must not receive any Forgejo token or secret'
fi

stamp_verifier="$FIXTURE/policy-stamp-verifier.py"
awk '/^      - name: Verify source-policy workflow review stamp$/ { found = 1; next }
     found && /^          python3 -I - <<'\''PY'\''$/ { capture = 1; next }
     capture && /^          PY$/ { exit }
     capture { sub(/^          /, ""); print }' "$WORKFLOW" >"$stamp_verifier"
[[ "$(grep -c . "$stamp_verifier")" -gt 50 ]] ||
  fail 'source-policy stamp verifier Python block could not be extracted from source-approval.yml'

python3 -I - "$stamp_verifier" "$WORKFLOW" "$FIXTURE/stamp-tests" <<'PY' ||
import http.server
import json
import os
from pathlib import Path
import shutil
import socketserver
import subprocess
import sys
import threading

verifier_path = Path(sys.argv[1])
workflow_path = Path(sys.argv[2])
root = Path(sys.argv[3])
root.mkdir(parents=True, exist_ok=True)

BASE_POLICY = json.dumps({"schema_version": 1, "exceptions": []}, indent=2) + "\n"
CAND_POLICY = json.dumps({
    "schema_version": 1,
    "exceptions": [{
        "kind": "osv",
        "advisory_id": "RUSTSEC-2021-0003",
        "package": "smallvec",
        "reason": "mechanically unreached test fixture",
        "owner": "noel",
        "expires": "2099-01-01",
    }],
}, indent=2) + "\n"
BASE_GITLEAKS = 'title = "base-gitleaks"\n'
CAND_GITLEAKS = 'title = "candidate-gitleaks"\n'
BASE_BUN = '{"base": true}\n'
CAND_BUN = '{"candidate": true}\n'

HEAD = "a" * 40
BASE = "b" * 40
OTHER = "c" * 40
TOKEN = "synthetic-job-token-for-unit-test"


class FakeForgejo:
    def __init__(self):
        self.pulls = {}
        self.reviews = {}
        self.status_override = None
        self.requests = []
        self.expected_token = TOKEN
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                outer.requests.append((self.path, self.headers.get("Authorization")))
                if outer.expected_token and self.headers.get("Authorization") != f"token {outer.expected_token}":
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"message":"unauthorized"}')
                    return
                if outer.status_override is not None:
                    self.send_response(outer.status_override)
                    self.end_headers()
                    self.wfile.write(b'{"message":"forced error"}')
                    return
                prefix = "/api/v1/repos/codewire/codewire/pulls/"
                if not self.path.startswith(prefix):
                    self.send_response(404)
                    self.end_headers()
                    return
                rest = self.path[len(prefix):]
                path_part, _, query = rest.partition("?")
                segments = path_part.split("/")
                if len(segments) == 1 and segments[0].isdigit():
                    num = int(segments[0])
                    if num not in outer.pulls:
                        self.send_response(404)
                        self.end_headers()
                        return
                    payload = json.dumps(outer.pulls[num]).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if len(segments) == 2 and segments[0].isdigit() and segments[1] == "reviews":
                    num = int(segments[0])
                    params = dict(kv.split("=", 1) for kv in query.split("&") if "=" in kv)
                    page = int(params.get("page", "1"))
                    limit = int(params.get("limit", "50"))
                    all_reviews = outer.reviews.get(num, [])
                    start = (page - 1) * limit
                    chunk = all_reviews[start:start + limit]
                    if page > 1 and not chunk:
                        # Forgejo 17 returns null on a page past the end.
                        payload = b"null"
                    else:
                        payload = json.dumps(chunk).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.send_response(404)
                self.end_headers()

        class Server(socketserver.TCPServer):
            allow_reuse_address = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def reset(self):
        self.pulls.clear()
        self.reviews.clear()
        self.status_override = None
        self.requests.clear()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def make_pr(number, head_sha, *, state="open", merged=False, base_ref="main", author_login="noel", author_id=36):
    return {
        "number": number,
        "state": state,
        "merged": merged,
        "user": {"login": author_login, "id": author_id},
        "head": {"sha": head_sha, "ref": f"feat/pr-{number}"},
        "base": {"sha": BASE, "ref": base_ref},
    }


def make_review(
    rid,
    body,
    *,
    state="COMMENT",
    login="codewire-review-bot",
    uid=109,
    commit_id=HEAD,
    dismissed=False,
    stale=False,
    submitted_at="2026-11-30T10:00:00Z",
    updated_at="2026-11-30T10:00:00Z",
):
    return {
        "id": rid,
        "state": state,
        "body": body,
        "user": {"login": login, "id": uid},
        "commit_id": commit_id,
        "dismissed": dismissed,
        "stale": stale,
        "submitted_at": submitted_at,
        "updated_at": updated_at,
    }


def make_workspace(name, *, base_policy=BASE_POLICY, cand_policy=CAND_POLICY, symlink_cand=False, symlink_parent=False):
    ws = root / f"ws-{name}"
    if ws.exists():
        shutil.rmtree(ws)
    (ws / ".source-approval-base/.supplychain").mkdir(parents=True, exist_ok=True)
    (ws / "candidate").mkdir(parents=True, exist_ok=True)
    (ws / ".source-approval-base/.supplychain/source-policy.json").write_text(base_policy, encoding="utf-8")
    (ws / ".source-approval-base/.gitleaks.toml").write_text(BASE_GITLEAKS, encoding="utf-8")
    (ws / ".source-approval-base/.supplychain/bun-baseline.json").write_text(BASE_BUN, encoding="utf-8")
    (ws / "candidate/.gitleaks.toml").write_text(CAND_GITLEAKS, encoding="utf-8")
    if symlink_parent:
        outside = ws / "outside-supplychain"
        outside.mkdir(parents=True, exist_ok=True)
        (outside / "source-policy.json").write_text(cand_policy or CAND_POLICY, encoding="utf-8")
        (outside / "bun-baseline.json").write_text(CAND_BUN, encoding="utf-8")
        os.symlink(str(outside), ws / "candidate/.supplychain")
    else:
        (ws / "candidate/.supplychain").mkdir(parents=True, exist_ok=True)
        (ws / "candidate/.supplychain/bun-baseline.json").write_text(CAND_BUN, encoding="utf-8")
        cand_path = ws / "candidate/.supplychain/source-policy.json"
        if symlink_cand:
            os.symlink("../.gitleaks.toml", cand_path)
        elif cand_policy is not None:
            cand_path.write_text(cand_policy, encoding="utf-8")
    return ws


def run_verifier(ws, fake, *, event_name="pull_request_target", batch=False, head_sha=HEAD, base_sha=BASE,
                 pr_number=7, token=TOKEN, reviewers="codewire-review-bot=109"):
    out_file = ws / "forgejo.out"
    if out_file.exists():
        out_file.unlink()
    event_file = ws / "event.json"
    event_file.write_text(json.dumps({
        "pull_request": {"number": pr_number, "head": {"sha": head_sha}, "base": {"sha": base_sha}}
    }), encoding="utf-8")
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_WORKSPACE": str(ws),
        "GITHUB_SERVER_URL": fake.url,
        "GITHUB_REPOSITORY": "codewire/codewire",
        "GITEA_TOKEN": token,
        "EVENT_NAME": event_name,
        "EVENT_PATH": str(event_file),
        "BATCH": "true" if batch else "false",
        "HEAD_SHA": head_sha,
        "BASE_SHA": base_sha,
        "WORKFLOW_REVIEWERS": reviewers,
        "FORGEJO_OUTPUT": str(out_file),
    }
    proc = subprocess.run(
        [sys.executable, "-I", str(verifier_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, f"verifier exited {proc.returncode}: {proc.stderr}\n{proc.stdout}"
    lines = out_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and lines[0] in ("use_candidate_policy=true", "use_candidate_policy=false"), lines
    return lines[0] == "use_candidate_policy=true", proc.stdout.strip()


def run_scan_policy_install(ws, use_candidate):
    """Run the workflow's own input-installation block and return the CompletedProcess."""
    wf_lines = workflow_path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, l in enumerate(wf_lines) if l.strip() == "source_policy=.supplychain/source-policy.json")
    end = next(i for i, l in enumerate(wf_lines) if "# BEGIN scanner-configuration guard" in l)
    snippet = "\n".join(line[10:] if line.startswith("          ") else line for line in wf_lines[start:end])
    cand = ws / "candidate"
    subprocess.run(["git", "-C", str(cand), "init", "-q"], check=True)
    script = ws / "install-policy.sh"
    script.write_text("set -euo pipefail\n" + snippet + "\n", encoding="utf-8")
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_WORKSPACE": str(ws),
        "EVENT_NAME": "pull_request_target",
        "BATCH": "false",
        "USE_CANDIDATE_SOURCE_POLICY": "true" if use_candidate else "false",
    }
    return subprocess.run(["bash", str(script)], cwd=str(cand), env=env, capture_output=True, text=True, check=False)


def assert_scan_policy_selection(ws, use_candidate, expected_policy):
    proc = run_scan_policy_install(ws, use_candidate)
    assert proc.returncode == 0, f"install block failed: {proc.stderr}\n{proc.stdout}"
    cand = ws / "candidate"
    assert (cand / ".trusted-base-source-policy.json").read_text(encoding="utf-8") == expected_policy
    # Gitleaks and Bun baseline ALWAYS come from protected base, never candidate.
    assert (cand / ".trusted-base-gitleaks.toml").read_text(encoding="utf-8") == BASE_GITLEAKS
    assert (cand / ".trusted-base-bun-baseline.json").read_text(encoding="utf-8") == BASE_BUN


fake = FakeForgejo()
try:
    # 1. Unchanged policy: short-circuits with zero API calls.
    ws = make_workspace("unchanged", cand_policy=BASE_POLICY)
    used, msg = run_verifier(ws, fake)
    assert used is False and not fake.requests, (used, msg, fake.requests)
    assert_scan_policy_selection(ws, used, BASE_POLICY)

    # 2. Negative: unstamped PR (no reviews) evaluates strictly against main's policy.
    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD)
    fake.reviews[7] = []
    ws = make_workspace("pr-unstamped")
    used, msg = run_verifier(ws, fake)
    assert used is False, msg
    assert_scan_policy_selection(ws, used, BASE_POLICY)

    # 3. Negative: cw-review and cw-ci stamps do not count, even if line 2+
    # quotes a cw-security approval line (shared codewire-review-bot account).
    for session in ("cw-review", "cw-ci"):
        fake.reset()
        fake.pulls[7] = make_pr(7, HEAD)
        fake.reviews[7] = [make_review(1, f"Review ({session}), head {HEAD}: approve", state="APPROVED")]
        ws = make_workspace(f"pr-wrong-session-{session}")
        used, msg = run_verifier(ws, fake)
        assert used is False, (session, msg)

    for label, body in (
        ("quoted-by-cw-review", f"Review (cw-review), head {HEAD}: approve\n\nNeeds:\nReview (cw-security), head {HEAD}: approve"),
        ("leading-blank-line", f"\nReview (cw-security), head {HEAD}: approve"),
    ):
        fake.reset()
        fake.pulls[7] = make_pr(7, HEAD)
        fake.reviews[7] = [make_review(1, body, state="APPROVED")]
        ws = make_workspace(f"pr-line2-{label}")
        used, msg = run_verifier(ws, fake)
        assert used is False, (label, msg)

    # 4. Negative: wrong account login or numeric id.
    for login, uid in (("noel", 36), ("codewire-review-bot", 999), ("someone-else", 109)):
        fake.reset()
        fake.pulls[7] = make_pr(7, HEAD)
        fake.reviews[7] = [make_review(1, f"Review (cw-security), head {HEAD}: approve", login=login, uid=uid)]
        ws = make_workspace(f"pr-wrong-account-{login}-{uid}")
        used, msg = run_verifier(ws, fake)
        assert used is False, (login, uid, msg)

    # 5. Negative: PR author cannot self-approve.
    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD, author_login="codewire-review-bot", author_id=109)
    fake.reviews[7] = [make_review(1, f"Review (cw-security), head {HEAD}: approve")]
    ws = make_workspace("pr-self-approve")
    used, msg = run_verifier(ws, fake)
    assert used is False, msg

    # 6. Negative: stamp for a different head SHA or a too-short prefix (<16 hex).
    for named in (OTHER, HEAD[:15], HEAD[:9]):
        fake.reset()
        fake.pulls[7] = make_pr(7, HEAD)
        fake.reviews[7] = [make_review(1, f"Review (cw-security), head {named}: approve")]
        ws = make_workspace(f"pr-bad-head-{len(named)}")
        used, msg = run_verifier(ws, fake)
        assert used is False, (named, msg)

    # 7. Negative: cw-security withdrew workflow approval.
    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD)
    fake.reviews[7] = [
        make_review(1, f"Review (cw-security), head {HEAD}: approve"),
        make_review(2, f"Review (cw-security), head {HEAD}: changes requested"),
    ]
    ws = make_workspace("pr-withdrawn")
    used, msg = run_verifier(ws, fake)
    assert used is False, msg

    # 8. Negative: standing REQUEST_CHANGES blocks even with cw-security stamp.
    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD)
    fake.reviews[7] = [
        make_review(1, f"Review (cw-security), head {HEAD}: approve", state="COMMENT"),
        make_review(2, f"Review (cw-review), head {HEAD}: changes requested", state="REQUEST_CHANGES"),
    ]
    ws = make_workspace("pr-changes-requested")
    used, msg = run_verifier(ws, fake)
    assert used is False, msg

    # 9. Negative: manual dismissal stays dismissed.
    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD)
    fake.reviews[7] = [
        make_review(1, f"Review (cw-security), head {HEAD}: approve", dismissed=True,
                    submitted_at="2026-11-30T10:00:00Z", updated_at="2026-11-30T11:00:00Z"),
        make_review(2, f"Review (cw-review), head {HEAD}: approve", state="APPROVED",
                    submitted_at="2026-11-30T10:05:00Z", updated_at="2026-11-30T10:05:00Z"),
    ]
    ws = make_workspace("pr-manually-dismissed")
    used, msg = run_verifier(ws, fake)
    assert used is False, msg

    # 10. Negative: closed PR, non-main base, API 500, missing token, symlinked candidate policy.
    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD, state="closed")
    fake.reviews[7] = [make_review(1, f"Review (cw-security), head {HEAD}: approve")]
    assert run_verifier(make_workspace("pr-closed"), fake)[0] is False

    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD, base_ref="feature-branch")
    fake.reviews[7] = [make_review(1, f"Review (cw-security), head {HEAD}: approve")]
    assert run_verifier(make_workspace("pr-non-main"), fake)[0] is False

    fake.reset()
    fake.status_override = 500
    assert run_verifier(make_workspace("pr-api-500"), fake)[0] is False

    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD)
    fake.reviews[7] = [make_review(1, f"Review (cw-security), head {HEAD}: approve")]
    assert run_verifier(make_workspace("pr-no-token"), fake, token="")[0] is False
    assert run_verifier(make_workspace("pr-symlink", symlink_cand=True), fake)[0] is False
    assert not fake.requests, f"symlinked leaf file triggered API calls: {fake.requests}"
    ws_sym_parent = make_workspace("pr-symlink-parent", symlink_parent=True)
    assert run_verifier(ws_sym_parent, fake)[0] is False
    assert not fake.requests, f"symlinked .supplychain parent triggered API calls: {fake.requests}"
    # Even if forced, install_trusted_input refuses a symlinked .supplychain parent directory.
    proc_sym_parent = run_scan_policy_install(ws_sym_parent, True)
    assert proc_sym_parent.returncode == 65, (proc_sym_parent.returncode, proc_sym_parent.stderr)

    # 11. Positive: verified cw-security --workflow COMMENT stamp selects candidate policy,
    # while .gitleaks.toml and bun-baseline.json still come from protected base.
    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD)
    fake.reviews[7] = [make_review(1, f"Review (cw-security), head {HEAD}: approve", state="COMMENT")]
    ws = make_workspace("pr-stamped")
    used, msg = run_verifier(ws, fake)
    assert used is True, msg
    assert_scan_policy_selection(ws, used, CAND_POLICY)

    # 12. Positive: Forgejo 17 auto-dismissal by a later cw-review APPROVED review on the same commit.
    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD)
    fake.reviews[7] = [
        make_review(1, f"Review (cw-security), head {HEAD}: approve", state="COMMENT", dismissed=True,
                    submitted_at="2026-11-30T10:00:00Z", updated_at="2026-11-30T10:05:00Z"),
        make_review(2, f"Review (cw-review), head {HEAD}: approve", state="APPROVED",
                    submitted_at="2026-11-30T10:05:00Z", updated_at="2026-11-30T10:05:00Z"),
    ]
    ws = make_workspace("pr-superseded-dismissal")
    used, msg = run_verifier(ws, fake)
    assert used is True, msg

    # 13. Positive: re-approved after earlier withdrawal, and paginated across 2 pages (> 50 reviews).
    fake.reset()
    fake.pulls[7] = make_pr(7, HEAD)
    fake.reviews[7] = [make_review(i, f"Review (cw-review), head {OTHER}: approve", state="COMMENT", commit_id=OTHER)
                       for i in range(1, 52)]
    fake.reviews[7].append(make_review(52, f"Review (cw-security), head {HEAD}: changes requested"))
    fake.reviews[7].append(make_review(53, f"Re-review (cw-security), head {HEAD}: approve"))
    ws = make_workspace("pr-paginated-reapproved")
    used, msg = run_verifier(ws, fake)
    assert used is True, msg

    # 14. Merge-queue batch (push on mq/**) end-to-end tests with real Git + merge-tree.
    def git(repo, *args):
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            env={
                "PATH": os.environ["PATH"],
                "GIT_AUTHOR_NAME": "Fixture",
                "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                "GIT_COMMITTER_NAME": "Fixture",
                "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
                "GIT_CONFIG_NOSYSTEM": "1",
            },
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    origin = root / "origin.git"
    git(root, "init", "--bare", "-q", str(origin))
    work = root / "work"
    git(root, "clone", "-q", str(origin), str(work))
    git(work, "checkout", "-q", "-b", "main")
    (work / ".supplychain").mkdir(parents=True)
    (work / ".supplychain/source-policy.json").write_text(BASE_POLICY, encoding="utf-8")
    (work / ".supplychain/bun-baseline.json").write_text(BASE_BUN, encoding="utf-8")
    (work / ".gitleaks.toml").write_text(BASE_GITLEAKS, encoding="utf-8")
    (work / "README.md").write_text("base\n", encoding="utf-8")
    git(work, "add", "-A")
    git(work, "commit", "-q", "--no-gpg-sign", "-m", "init")
    main_sha = git(work, "rev-parse", "HEAD")
    git(work, "push", "-q", "origin", "main")

    # PR #41: regular change (does not touch source-policy.json)
    git(work, "checkout", "-q", "-b", "pr-41", main_sha)
    (work / "README.md").write_text("base\npr41\n", encoding="utf-8")
    git(work, "commit", "-q", "--no-gpg-sign", "-am", "docs: pr41")
    pr41_head = git(work, "rev-parse", "HEAD")
    git(work, "push", "-q", "origin", f"{pr41_head}:refs/pull/41/head")

    # PR #42: stamped source-policy.json exception
    git(work, "checkout", "-q", "-b", "pr-42", main_sha)
    (work / ".supplychain/source-policy.json").write_text(CAND_POLICY, encoding="utf-8")
    git(work, "commit", "-q", "--no-gpg-sign", "-am", "supply-chain: except RUSTSEC-2021-0003")
    pr42_head = git(work, "rev-parse", "HEAD")
    git(work, "push", "-q", "origin", f"{pr42_head}:refs/pull/42/head")

    # PR #43: unstamped source-policy.json exception
    git(work, "checkout", "-q", "-b", "pr-43", main_sha)
    cand_policy_43 = CAND_POLICY.replace("RUSTSEC-2021-0003", "RUSTSEC-2021-9999")
    (work / ".supplychain/source-policy.json").write_text(cand_policy_43, encoding="utf-8")
    git(work, "commit", "-q", "--no-gpg-sign", "-am", "supply-chain: unstamped")
    pr43_head = git(work, "rev-parse", "HEAD")
    git(work, "push", "-q", "origin", f"{pr43_head}:refs/pull/43/head")

    def make_batch_ws(name, squashes, *, cand_policy_override=None):
        """squashes: list of (pr_head_or_none, commit_msg, extra_policy_tamper_or_none)"""
        branch = f"mq/{name}"
        git(work, "checkout", "-q", "-B", branch, main_sha)
        for pr_head, msg, tamper in squashes:
            if pr_head is not None:
                git(work, "merge", "--squash", "-q", pr_head)
            if tamper is not None:
                (work / ".supplychain/source-policy.json").write_text(tamper, encoding="utf-8")
                git(work, "add", ".supplychain/source-policy.json")
            git(work, "commit", "-q", "--no-gpg-sign", "-m", msg)
        batch_tip = git(work, "rev-parse", "HEAD")
        git(work, "push", "-q", "origin", f"{batch_tip}:refs/heads/{branch}")

        final_policy = cand_policy_override if cand_policy_override is not None else (
            work / ".supplychain/source-policy.json"
        ).read_text(encoding="utf-8")
        ws = make_workspace(f"batch-{name}", base_policy=BASE_POLICY, cand_policy=final_policy)
        git(root, "clone", "-q", str(origin), str(ws / ".batch-history"))
        git(ws / ".batch-history", "checkout", "-q", "--detach", batch_tip)
        return ws, batch_tip

    fake.reset()
    fake.pulls[41] = make_pr(41, pr41_head)
    fake.reviews[41] = []
    fake.pulls[42] = make_pr(42, pr42_head)
    fake.reviews[42] = [make_review(10, f"Review (cw-security), head {pr42_head}: approve", commit_id=pr42_head)]
    fake.pulls[43] = make_pr(43, pr43_head)
    fake.reviews[43] = []

    # 14a. Positive: solo single-PR stamped batch.
    ws, tip = make_batch_ws("single-stamped", [(pr42_head, "supply-chain: except (#42)\n\nReviewed-on: #42", None)])
    used, msg = run_verifier(ws, fake, event_name="push", batch=True, head_sha=tip, base_sha=main_sha)
    assert used is True, msg

    # 14b. Negative: multi-PR batch (unrelated PR #41 + stamped policy PR #42) must not
    # adopt candidate source-policy.json so unrelated PRs are never evaluated under a relaxed policy.
    ws, tip = make_batch_ws("multi-stamped", [
        (pr41_head, "docs: pr41 (#41)\n\nReviewed-on: #41", None),
        (pr42_head, "supply-chain: except (#42)\n\nReviewed-on: #42", None),
    ])
    used, msg = run_verifier(ws, fake, event_name="push", batch=True, head_sha=tip, base_sha=main_sha)
    assert used is False, msg

    # 14c. Negative: unstamped policy PR #43 in batch.
    ws, tip = make_batch_ws("single-unstamped", [(pr43_head, "supply-chain: unstamped (#43)\n\nReviewed-on: #43", None)])
    used, msg = run_verifier(ws, fake, event_name="push", batch=True, head_sha=tip, base_sha=main_sha)
    assert used is False, msg

    # 14d. Negative: tampered batch commit masquerading as stamped PR #42 (merge-tree mismatch).
    ws, tip = make_batch_ws("tampered-42", [
        (pr42_head, "supply-chain: except (#42)\n\nReviewed-on: #42", cand_policy_43),
    ])
    used, msg = run_verifier(ws, fake, event_name="push", batch=True, head_sha=tip, base_sha=main_sha)
    assert used is False, msg

    # 14e. Negative: missing Reviewed-on trailer in batch commit.
    ws, tip = make_batch_ws("missing-trailer", [(pr42_head, "supply-chain: except (#42)", None)])
    used, msg = run_verifier(ws, fake, event_name="push", batch=True, head_sha=tip, base_sha=main_sha)
    assert used is False, msg

    # 14f. Negative: multi-PR batch with one stamped policy PR (#42) and one unstamped policy PR (#43).
    ws, tip = make_batch_ws("mixed-stamped-unstamped", [
        (pr42_head, "supply-chain: except (#42)\n\nReviewed-on: #42", None),
        (None, "supply-chain: unstamped (#43)\n\nReviewed-on: #43", cand_policy_43),
    ])
    used, msg = run_verifier(ws, fake, event_name="push", batch=True, head_sha=tip, base_sha=main_sha)
    assert used is False, msg
finally:
    fake.close()
PY
  fail 'source-policy workflow review stamp verification tests failed'

expected_supplychain="$(sed -n 's/^ *EXPECTED_SUPPLYCHAIN: \([0-9a-f]\{40\}\)$/\1/p' "$WORKFLOW")"
[[ "$expected_supplychain" =~ ^[0-9a-f]{40}$ ]] || fail 'the workflow names no sealed Supplychain revision'
sealed() { # supplychain arguments, run as the sealed revision
  EXPECTED_SUPPLYCHAIN="$expected_supplychain" supplychain "$@"
}
if [[ "$(sealed version 2>/dev/null || true)" != "supplychain $expected_supplychain" ]]; then
  # The CI runner image seals every pinned revision and selects one by
  # EXPECTED_SUPPLYCHAIN. A workstation usually has some other build.
  [[ -z "${CI:-}${GITHUB_ACTIONS:-}" ]] ||
    fail "the sealed Supplychain revision $expected_supplychain is not in this runner image"
  printf '[test-source-approval-workflow] note: supplychain %s is not installed here; the sealed-scanner cases were skipped\n' \
    "${expected_supplychain:0:12}"
  printf '[test-source-approval-workflow] PASS\n'
  exit 0
fi
command -v osv-scanner >/dev/null || fail 'osv-scanner is required for the sealed-scanner cases'

database="$FIXTURE/advisory-database"
mkdir -p "$database/osv-scanner/crates.io" "$FIXTURE/supplychain-data"
python3 -I - "$database/osv-scanner/crates.io/all.zip" <<'PY'
import json, sys, zipfile

record = {
    "schema_version": "1.4.0",
    "id": "RUSTSEC-2021-0003",
    "modified": "2023-06-13T13:10:24Z",
    "published": "2021-01-08T12:00:00Z",
    "summary": "Buffer overflow in SmallVec::insert_many",
    "affected": [{
        "package": {"ecosystem": "crates.io", "name": "smallvec"},
        "ranges": [{"type": "SEMVER", "events": [
            {"introduced": "0.6.3"}, {"fixed": "0.6.14"},
            {"introduced": "1.0.0"}, {"fixed": "1.6.1"},
        ]}],
    }],
}
with zipfile.ZipFile(sys.argv[1], "w") as archive:
    archive.writestr("RUSTSEC-2021-0003.json", json.dumps(record))
PY
export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$database"
export SUPPLYCHAIN_DATA_DIR="$FIXTURE/supplychain-data"

candidate_repository() { # NAME: an empty Git repository for a candidate tree
  local tree="$FIXTURE/candidate-$1"
  mkdir -p "$tree"
  git -C "$tree" init -q
  printf '%s' "$tree"
}
track() { # TREE
  git -C "$1" add -A
  git -C "$1" -c user.name=fixture -c user.email=fixture@example.invalid \
    -c commit.gpgsign=false commit -q -m 'candidate'
}

suppressing="$(candidate_repository suppressing)"
for directory in "$suppressing" "$suppressing/crates/nested"; do
  mkdir -p "$directory"
  cat >"$directory/Cargo.lock" <<'LOCK'
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "fixture"
version = "0.1.0"
dependencies = [
 "smallvec",
]

[[package]]
name = "smallvec"
version = "1.6.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1a55ca5f3b68e41c979bf8c46a6f1da892ca4db8f94023ce0bd32407573b1ac0"
LOCK
  printf '[[IgnoredVulns]]\nid = "RUSTSEC-2021-0003"\nreason = "a candidate hiding a finding"\n' \
    >"$directory/osv-scanner.toml"
done
track "$suppressing"

# The first layer refuses this tree and names both files.
[[ "$(guard_exit "$suppressing")" == 65 ]] ||
  fail 'the guard admitted a tree whose osv-scanner.toml files ignore an advisory'
refused="$(guard_output "$suppressing")"
for named in ./osv-scanner.toml ./crates/nested/osv-scanner.toml; do
  grep -Fxq "$named" <<<"$refused" || fail "the guard did not name $named"
done

# Control: the files do hide the advisory from a scanner that reads them.
honoured="$(cd "$suppressing" && osv-scanner scan source --offline --offline-vulnerabilities \
  --no-resolve --recursive --format json . 2>/dev/null || true)"
[[ "$(jq -r '[.results[]?.packages[]?.vulnerabilities[]?.id] | length' <<<"$honoured")" == 0 ]] ||
  fail 'the fixture osv-scanner.toml files do not hide the advisory, so this case proves nothing'

# The second layer: the sealed scanner reports it for both lock files.
report="$FIXTURE/suppressing-report.json"
status=0
(cd "$suppressing" && sealed --no-update --osv-offline --json ci --policy=strict . >"$report" 2>"$FIXTURE/suppressing.log") ||
  status=$?
[[ "$status" != 0 ]] || fail 'the sealed scan passed a tree with a known advisory'
found="$(jq -r --arg root "$suppressing/" \
  '[.findings.osv[]? | select(.ids | index("RUSTSEC-2021-0003")) | .source_path | ltrimstr($root)] | sort | join(" ")' \
  "$report")"
[[ "$found" == 'Cargo.lock crates/nested/Cargo.lock' ]] || {
  cat "$FIXTURE/suppressing.log" >&2
  fail "the sealed scan reported the ignored advisory for '$found', not for both lock files"
}

# The allow marker: a token Gitleaks reports, and the same token beside the
# marker. The token is derived here; it is no credential and is never stored.
token="ghp_$(printf 'codewire source-approval fixture' | sha256sum | cut -c1-36)"
# supplychain exits 1 for findings, 2 for a usage error and 3 when it could
# not scan, so only 1 means the token was reported.
secrets_exit() { # TREE
  (cd "$1" && sealed secrets . >/dev/null 2>&1) && echo 0 || echo "$?"
}
plain="$(candidate_repository plain-token)"
printf 'token = "%s"\n' "$token" >"$plain/config.py"
track "$plain"
status="$(secrets_exit "$plain")"
[[ "$status" == 1 ]] ||
  fail "the sealed secrets scan exited $status, not 1, for the fixture token, so the marker case proves nothing"
[[ "$(guard_exit "$plain")" == 0 ]] || fail 'the guard refused a tree without an allow marker'
marked="$(candidate_repository marked-token)"
printf 'token = "%s"  # %s\n' "$token" "$marker" >"$marked/config.py"
track "$marked"
[[ "$(guard_exit "$marked")" == 65 ]] || fail 'the guard admitted a token beside an allow marker'
# Control: the marker does hide the token from a Gitleaks that reads it.
gitleaks_exit() { # TREE
  gitleaks dir --no-banner --redact --exit-code 23 "$1" >/dev/null 2>&1 && echo 0 || echo "$?"
}
[[ "$(gitleaks_exit "$plain")" == 23 && "$(gitleaks_exit "$marked")" == 0 ]] ||
  fail 'the allow marker does not hide the fixture token from Gitleaks, so the marker case proves nothing'
# The second layer: the sealed scanner reports the token beside the marker.
status="$(secrets_exit "$marked")"
[[ "$status" == 1 ]] ||
  fail "the sealed secrets scan exited $status, not 1, for a token beside an allow marker (#3991)"

# #6802: end-to-end sealed scan policy selection proof. A candidate with
# smallvec 1.6.0 (RUSTSEC-2021-0003) and a candidate source-policy exception
# fails when evaluated against main's policy (unstamped PR) and passes when
# evaluated against its own policy (verified cw-security --workflow stamp).
policy_cand="$(candidate_repository policy-exception)"
cat >"$policy_cand/Cargo.lock" <<'LOCK'
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "fixture"
version = "0.1.0"
dependencies = [
 "smallvec",
]

[[package]]
name = "smallvec"
version = "1.6.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1a55ca5f3b68e41c979bf8c46a6f1da892ca4db8f94023ce0bd32407573b1ac0"
LOCK
mkdir -p "$policy_cand/.supplychain"
cat >"$FIXTURE/base-source-policy.json" <<'JSON'
{
  "schema_version": 1,
  "advisories": {
    "minimum_severity": "any",
    "only_fixed": false
  },
  "exceptions": []
}
JSON
cat >"$policy_cand/.supplychain/source-policy.json" <<'JSON'
{
  "schema_version": 1,
  "advisories": {
    "minimum_severity": "any",
    "only_fixed": false
  },
  "exceptions": [
    {
      "kind": "osv",
      "advisory_id": "RUSTSEC-2021-0003",
      "package": "smallvec",
      "reason": "test fixture exception",
      "owner": "noel",
      "expires": "2099-01-01"
    }
  ]
}
JSON
track "$policy_cand"
unstamped_status=0
(cd "$policy_cand" && sealed --no-update --osv-offline --source-policy="$FIXTURE/base-source-policy.json" \
  ci --policy=strict . >/dev/null 2>"$FIXTURE/unstamped-scan.log") || unstamped_status=$?
[[ "$unstamped_status" != 0 ]] ||
  fail 'an unstamped candidate carrying its own source-policy.json exception passed against main policy'
stamped_status=0
(cd "$policy_cand" && sealed --no-update --osv-offline --source-policy="$policy_cand/.supplychain/source-policy.json" \
  ci --policy=strict . >/dev/null 2>"$FIXTURE/stamped-scan.log") || stamped_status=$?
[[ "$stamped_status" == 0 ]] || {
  cat "$FIXTURE/stamped-scan.log" >&2
  fail 'a stamped candidate evaluated against its own source-policy.json exception failed'
}

printf '[test-source-approval-workflow] PASS\n'
