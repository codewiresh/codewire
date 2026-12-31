#!/usr/bin/env bash
# Synthetic proof for scripts/ci/images/propose-workspace-agents-bump.sh:
# dry-run mode without tokens, signed commit + PR creation on
# automation/workspace-agents-bump, idempotency when an open PR already matches,
# update when a newer version arrives, and refusal of ambient GITEA_TOKEN or
# insecure token file permissions.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
CASES=0

fail() {
  printf '[test-propose-workspace-agents-bump] ERROR: %s\n' "$*" >&2
  exit 1
}
pass() { CASES=$((CASES + 1)); }

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/propose-workspace-agents-bump.XXXXXX")"
registry_pid=''
cleanup() {
  if [[ -n "$registry_pid" ]]; then
    kill "$registry_pid" 2>/dev/null || true
    wait "$registry_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

readonly TOKEN='synthetic-workspace-pin-bot-token-0123456789'
printf '%s' "$TOKEN" >"$work/bot-token"
chmod 0600 "$work/bot-token"
readonly SIGNING_TOKEN='synthetic-git-signing-token-0123456789'
printf '%s' "$SIGNING_TOKEN" >"$work/signing-token"
chmod 0600 "$work/signing-token"

ssh-keygen -q -t ed25519 -N '' -f "$work/signing-key"
printf 'n@noeljackson.com %s\n' "$(cat "$work/signing-key.pub")" >"$work/allowed_signers"
mkdir -p "$work/bin" "$work/runner"

cat >"$work/bin/fake-signer" <<SIGNER
#!/usr/bin/env bash
set -euo pipefail
[[ "\${OPENBAO_GIT_SIGNER_DIRECT:-}" == 1 ]]
[[ -f "\${OPENBAO_TOKEN_FILE:-}" && "\$(<"\$OPENBAO_TOKEN_FILE")" == "$SIGNING_TOKEN" ]]
file="\${@: -1}"
exec ssh-keygen -Y sign -n git -f "$work/signing-key" "\$file"
SIGNER
chmod 0755 "$work/bin/fake-signer"

# Start a loopback fake npm registry serving versions from $work/versions.json.
cat >"$work/versions.json" <<'JSON'
{
  "@anthropic-ai/claude-code": "2.1.358",
  "@earendil-works/pi-coding-agent": "1.0.0",
  "@earendil-works/pi-durable": "1.7.0",
  "@google/gemini-cli": "0.62.0",
  "@moonshot-ai/kimi-code": "2.1.1",
  "@openai/codex": "0.172.0",
  "@sourcegraph/amp": "0.0.1794830433-g119204"
}
JSON

python3 - "$work/versions.json" "$work/registry.port" <<'PY' &
import http.server, json, pathlib, sys, urllib.parse
versions_path = pathlib.Path(sys.argv[1])
port_path = pathlib.Path(sys.argv[2])

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = urllib.parse.unquote(self.path)
        versions = json.loads(versions_path.read_text())
        if path.endswith("/latest"):
            pkg = path[1:-len("/latest")]
            if pkg in versions:
                body = json.dumps({"name": pkg, "version": versions[pkg]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        self.send_response(404)
        self.end_headers()
    def log_message(self, fmt, *args):
        pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port_path.write_text(str(srv.server_address[1]))
srv.serve_forever()
PY
registry_pid=$!
for _ in $(seq 1 50); do
  [[ -s "$work/registry.port" ]] && break
  sleep 0.05
done
[[ -s "$work/registry.port" ]] || fail 'fake registry did not start'
REG_URL="http://127.0.0.1:$(cat "$work/registry.port")"
readonly REG_URL

# Fake npm that honors --ignore-scripts + --package-lock-only and ci --dry-run.
cat >"$work/bin/npm" <<NPM
#!/usr/bin/env python3
import json, pathlib, sys
args = sys.argv[1:]
assert "--ignore-scripts" in args, args
if args[0] == "install":
    assert "--package-lock-only" in args
    pkg = json.loads(pathlib.Path("package.json").read_text())
    deps = pkg["dependencies"]
    reg = "${REG_URL}"
    packages = {"": {"name": pkg["name"], "dependencies": deps}}
    for name, ver in sorted(deps.items()):
        packages[f"node_modules/{name}"] = {
            "version": ver,
            "resolved": f"{reg}/{name}/-/{name.split('/')[-1]}-{ver}.tgz",
            "integrity": "sha512-" + "a" * 86 + "==",
            "hasInstallScript": name in ("@anthropic-ai/claude-code", "@moonshot-ai/kimi-code"),
        }
    amp_ver = deps["@sourcegraph/amp"]
    packages["node_modules/@ampcode/cli"] = {
        "version": amp_ver,
        "resolved": f"{reg}/@ampcode/cli/-/cli-{amp_ver}.tgz",
        "integrity": "sha512-" + "b" * 86 + "==",
        "hasInstallScript": True,
    }
    pathlib.Path("package-lock.json").write_text(json.dumps({
        "name": pkg["name"], "lockfileVersion": 3, "packages": packages
    }, indent=2) + "\n")
elif args[0] == "ci":
    assert "--dry-run" in args
else:
    sys.exit(f"unexpected npm args: {args}")
NPM
chmod 0755 "$work/bin/npm"

cat >"$work/bin/osv-scanner" <<'OSV'
#!/usr/bin/env bash
exit 0
OSV
chmod 0755 "$work/bin/osv-scanner"

# Fake curl for Forgejo PR API.
cat >"$work/bin/curl" <<'CURL'
#!/usr/bin/env bash
set -euo pipefail
printf '%q ' "$@" >>"${FAKE_CURL_CALLS:?}"
printf '\n' >>"$FAKE_CURL_CALLS"
method='GET'
output=''
data_file=''
url=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --request) method="$2"; shift 2 ;;
    --output) output="$2"; shift 2 ;;
    --data-binary)
      data_file="${2#@}"
      [[ "$method" == GET ]] && method='POST'
      shift 2
      ;;
    --config|--header|--connect-timeout|--max-time) shift 2 ;;
    *) url="$1"; shift ;;
  esac
done
case "${method}:${url}" in
  GET:https://git.example.invalid/api/v1/repos/codewire/codewire/pulls\?state=open\&page=1\&limit=50)
    cp "${FAKE_OPEN_PRS:?}" "$output"
    ;;
  POST:https://git.example.invalid/api/v1/repos/codewire/codewire/pulls)
    cp "$data_file" "${FAKE_LAST_PR_PAYLOAD:?}"
    printf 'create\n' >>"${FAKE_API_EVENTS:?}"
    printf '{"number":42}\n' >"$output"
    ;;
  PATCH:https://git.example.invalid/api/v1/repos/codewire/codewire/pulls/42)
    cp "$data_file" "${FAKE_LAST_PR_PAYLOAD:?}"
    printf 'update:42\n' >>"${FAKE_API_EVENTS:?}"
    printf '{"number":42}\n' >"$output"
    ;;
  *)
    printf 'unexpected curl call: %s %s\n' "$method" "$url" >&2
    exit 91
    ;;
esac
CURL
chmod 0755 "$work/bin/curl"

# Fixture repository.
repo="$work/repo"
origin="$work/origin.git"
git init -q -b main "$repo"
git init -q --bare -b main "$origin"
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
mkdir -p "$repo/scripts/ci/images" "$repo/scripts/checks/security" \
  "$repo/images/workspace/agents" "$repo/crates/codewire-daemon/fixtures/agent-formats"
install -m 755 "$ROOT/scripts/ci/images/bump-workspace-agents.py" "$repo/scripts/ci/images/"
install -m 755 "$ROOT/scripts/ci/images/propose-workspace-agents-bump.sh" "$repo/scripts/ci/images/"
cat >"$repo/scripts/checks/security/audit-js-supply-chain.sh" <<'AUDIT'
#!/usr/bin/env bash
exit 0
AUDIT
chmod 0755 "$repo/scripts/checks/security/audit-js-supply-chain.sh"

cp "$ROOT/images/workspace/agents/package.json" "$repo/images/workspace/agents/package.json"
cp "$ROOT/crates/codewire-daemon/fixtures/agent-formats/manifest.json" \
  "$repo/crates/codewire-daemon/fixtures/agent-formats/manifest.json"
# Seed matching lockfile for the fake registry URL.
(cd "$repo/images/workspace/agents" && "$work/bin/npm" install --package-lock-only --ignore-scripts)

git -C "$repo" add -A
git -C "$repo" commit -qm init
git -C "$repo" remote add origin "$origin"
git -C "$repo" push -q -u origin main

export PATH="$work/bin:$PATH"
export RUNNER_TEMP="$work/runner"
export WORKSPACE_AGENTS_REGISTRY_URL="$REG_URL"
export FAKE_CURL_CALLS="$work/curl-calls"
export FAKE_OPEN_PRS="$work/open-prs.json"
export FAKE_LAST_PR_PAYLOAD="$work/last-pr.json"
export FAKE_API_EVENTS="$work/api-events"
printf '[]\n' >"$FAKE_OPEN_PRS"
: >"$FAKE_CURL_CALLS"
: >"$FAKE_API_EVENTS"

# 1. --dry-run succeeds without any tokens and makes no commits or API calls.
"$repo/scripts/ci/images/propose-workspace-agents-bump.sh" --dry-run >"$work/dry.out" 2>&1 ||
  fail "dry-run failed: $(cat "$work/dry.out")"
[[ ! -s "$FAKE_API_EVENTS" ]] || fail 'dry-run called Forgejo API'
git -C "$repo" checkout -- .
pass

# 2. Live run creates signed commit on automation/workspace-agents-bump and opens PR #42.
env -u GITEA_TOKEN \
  GITHUB_REPOSITORY=codewire/codewire \
  GITHUB_SERVER_URL=https://git.example.invalid \
  WORKSPACE_PIN_BOT_TOKEN_FILE="$work/bot-token" \
  GIT_SIGNING_TOKEN_FILE="$work/signing-token" \
  GIT_SIGNER_PROGRAM="$work/bin/fake-signer" \
  "$repo/scripts/ci/images/propose-workspace-agents-bump.sh" >"$work/run1.out" 2>&1 ||
  fail "run1 failed: $(cat "$work/run1.out")"
[[ "$(cat "$FAKE_API_EVENTS")" == 'create' ]] || fail "expected create, got $(cat "$FAKE_API_EVENTS")"
git -C "$origin" rev-parse --verify refs/heads/automation/workspace-agents-bump >/dev/null ||
  fail 'automation/workspace-agents-bump was not pushed'
git -C "$repo" -c gpg.ssh.allowedSignersFile="$work/allowed_signers" \
  verify-commit automation/workspace-agents-bump >/dev/null 2>&1 ||
  fail 'commit signature did not verify'
for secret in "$TOKEN" "$SIGNING_TOKEN"; do
  if grep -qF -- "$secret" "$FAKE_CURL_CALLS" "$work/run1.out"; then
    fail 'secret leaked to args or output'
  fi
done
pass

# 3. Second run with open PR #42 and identical package.json does not force-push or patch PR.
printf '[{"number":42,"head":{"ref":"automation/workspace-agents-bump"}}]\n' >"$FAKE_OPEN_PRS"
: >"$FAKE_API_EVENTS"
env -u GITEA_TOKEN \
  GITHUB_REPOSITORY=codewire/codewire \
  GITHUB_SERVER_URL=https://git.example.invalid \
  WORKSPACE_PIN_BOT_TOKEN_FILE="$work/bot-token" \
  GIT_SIGNING_TOKEN_FILE="$work/signing-token" \
  GIT_SIGNER_PROGRAM="$work/bin/fake-signer" \
  "$repo/scripts/ci/images/propose-workspace-agents-bump.sh" >"$work/run2.out" 2>&1 ||
  fail "run2 failed: $(cat "$work/run2.out")"
[[ ! -s "$FAKE_API_EVENTS" ]] || fail 'idempotent run unexpectedly updated PR'
grep -qF 'already carries the same agent versions' "$work/run2.out" || fail 'missing idempotency log'
pass

# 4. Newer version updates open PR #42 in place.
sed -i 's/2\.1\.358/2.1.359/' "$work/versions.json"
: >"$FAKE_API_EVENTS"
env -u GITEA_TOKEN \
  GITHUB_REPOSITORY=codewire/codewire \
  GITHUB_SERVER_URL=https://git.example.invalid \
  WORKSPACE_PIN_BOT_TOKEN_FILE="$work/bot-token" \
  GIT_SIGNING_TOKEN_FILE="$work/signing-token" \
  GIT_SIGNER_PROGRAM="$work/bin/fake-signer" \
  "$repo/scripts/ci/images/propose-workspace-agents-bump.sh" >"$work/run3.out" 2>&1 ||
  fail "run3 failed: $(cat "$work/run3.out")"
[[ "$(cat "$FAKE_API_EVENTS")" == 'update:42' ]] || fail "expected update:42, got $(cat "$FAKE_API_EVENTS")"
grep -qF '2.1.359' "$FAKE_LAST_PR_PAYLOAD" || fail 'updated PR body missing 2.1.359'
pass

# 5. Refuses ambient GITEA_TOKEN and world-readable token file.
if env GITEA_TOKEN=ambient \
  GITHUB_REPOSITORY=codewire/codewire \
  GITHUB_SERVER_URL=https://git.example.invalid \
  WORKSPACE_PIN_BOT_TOKEN_FILE="$work/bot-token" \
  GIT_SIGNING_TOKEN_FILE="$work/signing-token" \
  GIT_SIGNER_PROGRAM="$work/bin/fake-signer" \
  "$repo/scripts/ci/images/propose-workspace-agents-bump.sh" >/dev/null 2>&1; then
  fail 'accepted ambient GITEA_TOKEN'
fi
pass

chmod 0644 "$work/bot-token"
if env -u GITEA_TOKEN \
  GITHUB_REPOSITORY=codewire/codewire \
  GITHUB_SERVER_URL=https://git.example.invalid \
  WORKSPACE_PIN_BOT_TOKEN_FILE="$work/bot-token" \
  GIT_SIGNING_TOKEN_FILE="$work/signing-token" \
  GIT_SIGNER_PROGRAM="$work/bin/fake-signer" \
  "$repo/scripts/ci/images/propose-workspace-agents-bump.sh" >/dev/null 2>&1; then
  fail 'accepted non-0600 bot token file'
fi
pass

printf 'test-propose-workspace-agents-bump: PASS cases=%s\n' "$CASES"
