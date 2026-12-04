#!/usr/bin/env bash
# Hermetic tests for scripts/ci/release/check-release-readiness.sh (#6990).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly SCRIPT="$ROOT/scripts/ci/release/check-release-readiness.sh"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

repo="$tmp/repo"
mkdir -p "$repo/scripts/ci/release" "$repo/crates/codewire-server-core/migrations"
install -m 0755 "$SCRIPT" "$repo/scripts/ci/release/check-release-readiness.sh"
printf 'SELECT 1;\n' >"$repo/crates/codewire-server-core/migrations/0001_init.sql"
mig1_sha="$(sha384sum "$repo/crates/codewire-server-core/migrations/0001_init.sql" | awk '{print $1}')"

git -C "$repo" init -q -b main
git -C "$repo" config user.name test
git -C "$repo" config user.email test@example.invalid
git -C "$repo" add -A
git -C "$repo" commit -q -m init
main_sha="$(git -C "$repo" rev-parse HEAD)"

git -C "$repo" checkout -q -b feature
printf 'SELECT 2;\n' >"$repo/crates/codewire-server-core/migrations/0002_extra.sql"
git -C "$repo" add -A
git -C "$repo" commit -q -m feature
feature_sha="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" checkout -q main

# Stub workspace-image-pin.py and verify-release-support-pair.sh.
pin_ok="$tmp/pin-ok.py"
pin_fail="$tmp/pin-fail.py"
pair_ok="$tmp/pair-ok.sh"
pair_fail="$tmp/pair-fail.sh"
pair_called="$tmp/pair-called"
printf '#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n' >"$pin_ok"
printf '#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n' >"$pin_fail"
printf '#!/usr/bin/env bash\nprintf "called\\n" >>"%s"\nexit 0\n' "$pair_called" >"$pair_ok"
printf '#!/usr/bin/env bash\nprintf "called\\n" >>"%s"\nexit 1\n' "$pair_called" >"$pair_fail"
chmod 0755 "$pin_ok" "$pin_fail" "$pair_ok" "$pair_fail"

infra="$tmp/infra"
mkdir -p "$infra/scripts/sql"
printf "WITH pinned(version,checksum) AS (VALUES (1,'%s'))\n" "$mig1_sha" \
  >"$infra/scripts/sql/codewire-dev-credential-database-preflight.sql"

fail_test() {
  printf 'test-check-release-readiness: FAIL: %s\n' "$*" >&2
  exit 1
}

# 1. Dry-run precheck passes on main commit with fresh pin without calling
#    verify-release-support-pair.sh (offline/local checks only; untrusted-light
#    runners have no ghcr.io:443 egress).
rm -f "$pair_called"
CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_fail" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --dry-run-precheck >/dev/null \
  || fail_test 'expected dry-run precheck to pass on main without calling support-pair check'
if [[ -e "$pair_called" ]]; then
  fail_test 'dry-run precheck invoked verify-release-support-pair.sh'
fi

# 2. Refuses commit not on main.
if CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
   CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_fail" \
   bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$feature_sha" --dry-run-precheck >/dev/null 2>&1; then
  fail_test 'accepted commit not on main'
fi

# 3. Refuses stale workspace pin.
if CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_fail" \
   CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_fail" \
   bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --dry-run-precheck >/dev/null 2>&1; then
  fail_test 'accepted stale workspace pin'
fi

# 4. Full mode invokes verify-release-support-pair.sh and refuses missing support pair.
rm -f "$pair_called"
if CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
   CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_fail" \
   bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --skip-dev-receipt --no-infra >/dev/null 2>&1; then
  fail_test 'accepted missing support pair in full mode'
fi
if [[ ! -s "$pair_called" ]]; then
  fail_test 'full mode did not invoke verify-release-support-pair.sh'
fi

# 5. Full mode with matching infra pins passes (skipping API receipt).
rm -f "$pair_called"
CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --skip-dev-receipt --infra-dir "$infra" >/dev/null \
  || fail_test 'expected matching infra migration pin check to pass'
if [[ ! -s "$pair_called" ]]; then
  fail_test 'full mode (--skip-dev-receipt) did not invoke verify-release-support-pair.sh'
fi

# 6. Full mode refuses unpinned migration in infra.
printf "WITH pinned(version,checksum) AS (VALUES (99,'%s'))\n" "$mig1_sha" \
  >"$infra/scripts/sql/codewire-dev-credential-database-preflight.sql"
if CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
   CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
   bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --skip-dev-receipt --infra-dir "$infra" >/dev/null 2>&1; then
  fail_test 'accepted unpinned migration in infra'
fi

# 7. Full mode with mock Forgejo API verifies main CI + promote-dev pod-continuity held.
printf "WITH pinned(version,checksum) AS (VALUES (1,'%s'))\n" "$mig1_sha" \
  >"$infra/scripts/sql/codewire-dev-credential-database-preflight.sql"

port_file="$tmp/port"
python3 - "$port_file" "$main_sha" <<'PY' &
import http.server, json, sys, threading
port_file, sha = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.headers.get("Authorization") != "token test-token":
            self.send_response(401); self.end_headers(); return
        p = self.path
        def send_json(obj):
            body = json.dumps(obj).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
        def send_text(txt):
            body = txt.encode()
            self.send_response(200); self.end_headers(); self.wfile.write(body)
        if p.startswith("/api/v1/repos/codewire/codewire/actions/runs?"):
            send_json({"workflow_runs": [{"id": 100, "commit_sha": sha, "workflow_id": "ci.yaml", "event": "push", "prettyref": "main", "status": "success"}]})
        elif p == "/api/v1/repos/codewire/codewire/actions/runs/100/jobs":
            send_json([{"id": 101, "name": "Required verification", "status": "success", "attempt": 1}, {"id": 102, "name": "Verification selection", "status": "success", "attempt": 1}])
        elif p.startswith("/api/v1/repos/codewire/codewire/actions/jobs/102/logs"):
            send_text("2026-12-03T18:00:00Z selection=|valid:v3|policy|complete|\n")
        elif p.startswith("/api/v1/repos/codewire/deploy/actions/runs?"):
            send_json({"workflow_runs": [{"id": 200, "workflow_id": "promote-dev.yaml", "prettyref": "main", "status": "success"}]})
        elif p == "/api/v1/repos/codewire/deploy/actions/runs/200/jobs":
            send_json([{"id": 201, "name": "Commit one complete dev release", "status": "success", "attempt": 1}, {"id": 202, "name": "Run exact-source Dev acceptance smokes", "status": "success", "attempt": 1}])
        elif p.startswith("/api/v1/repos/codewire/deploy/actions/jobs/201/logs"):
            send_text(f"2026-12-03T18:01:00Z Checked out exact Codewire source {sha}\n")
        elif p.startswith("/api/v1/repos/codewire/deploy/actions/jobs/202/logs"):
            send_text(f"2026-12-03T18:02:00Z Checked out exact Codewire source {sha}\n2026-12-03T18:03:00Z [dev-acceptance] pod-continuity held\n")
        else:
            self.send_response(404); self.end_headers()
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
with open(port_file, "w") as f: f.write(str(srv.server_address[1]))
srv.serve_forever()
PY
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; rm -rf -- "$tmp"' EXIT
for _ in $(seq 1 50); do [[ -s "$port_file" ]] && break; sleep 0.1; done
port="$(cat "$port_file")"

rm -f "$pair_called"
GITEA_TOKEN=test-token \
GITHUB_SERVER_URL="http://127.0.0.1:${port}" \
CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --infra-dir "$infra" >/dev/null \
  || fail_test 'expected full readiness check with mock Forgejo API to pass'
if [[ ! -s "$pair_called" ]]; then
  fail_test 'full default mode did not invoke verify-release-support-pair.sh'
fi

# 8. Full default mode with mock Forgejo API still refuses missing support pair.
rm -f "$pair_called"
if GITEA_TOKEN=test-token \
   GITHUB_SERVER_URL="http://127.0.0.1:${port}" \
   CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
   CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_fail" \
   bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --infra-dir "$infra" >/dev/null 2>&1; then
  fail_test 'accepted missing support pair in full default mode'
fi
if [[ ! -s "$pair_called" ]]; then
  fail_test 'full default mode did not invoke verify-release-support-pair.sh on failure case'
fi

echo 'test-check-release-readiness: OK (8 cases)'
