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
git -C "$repo" -c commit.gpgsign=false commit -q -m init
main_sha="$(git -C "$repo" rev-parse HEAD)"

git -C "$repo" checkout -q -b feature
printf 'SELECT 2;\n' >"$repo/crates/codewire-server-core/migrations/0002_extra.sql"
git -C "$repo" add -A
git -C "$repo" -c commit.gpgsign=false commit -q -m feature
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
mode_file="$tmp/mock-mode"
printf 'held\n' >"$mode_file"
python3 - "$port_file" "$mode_file" "$main_sha" <<'PY' &
import http.server, json, sys, urllib.parse
port_file, mode_file, sha = sys.argv[1], sys.argv[2], sys.argv[3]
other_sha = "7" * 40
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.headers.get("Authorization") != "token test-token":
            self.send_response(401); self.end_headers(); return
        with open(mode_file) as f:
            mode = f.read().strip()
        parsed = urllib.parse.urlsplit(self.path)
        p = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        def send_json(obj):
            body = json.dumps(obj).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
        def send_text(txt):
            body = txt.encode()
            self.send_response(200); self.end_headers(); self.wfile.write(body)
        if p == "/api/v1/repos/codewire/codewire/actions/runs":
            send_json({"workflow_runs": [{"id": 100, "commit_sha": sha, "workflow_id": "ci.yaml", "event": "push", "prettyref": "main", "status": "success"}]})
        elif p == "/api/v1/repos/codewire/codewire/actions/runs/100/jobs":
            send_json([{"id": 101, "name": "Required verification", "status": "success", "attempt": 1}, {"id": 102, "name": "Verification selection", "status": "success", "attempt": 1}])
        elif p == "/api/v1/repos/codewire/codewire/actions/jobs/102/logs":
            send_text("2026-12-03T18:00:00Z selection=|valid:v3|policy|complete|\n")
        elif p == "/api/v1/repos/codewire/deploy/actions/runs":
            status = (qs.get("status") or [""])[0]
            if status == "success":
                created = "2000-01-01T00:00:00Z" if mode == "dev_before_source" else "2099-01-01T00:00:00Z"
                send_json({"workflow_runs": [{"id": 200, "workflow_id": "promote-dev.yaml", "prettyref": "main", "status": "success", "created": created}]})
            elif status == "failure":
                if mode in ("replaced_then_green_same_source", "replaced_other_source"):
                    send_json({"workflow_runs": [{"id": 199, "workflow_id": "promote-dev.yaml", "prettyref": "main", "status": "failure", "created": "2099-01-01T00:00:00Z"}]})
                elif mode == "page_full_new":
                    send_json({"workflow_runs": [{"id": 100 + i, "workflow_id": "promote-dev.yaml", "prettyref": "main", "status": "failure", "created": "2099-01-01T00:00:00Z"} for i in range(50)]})
                elif mode == "page_full_old":
                    send_json({"workflow_runs": [{"id": 100 + i, "workflow_id": "promote-dev.yaml", "prettyref": "main", "status": "failure", "created": "2000-01-01T00:00:00Z"} for i in range(50)]})
                else:
                    send_json({"workflow_runs": []})
            elif status == "cancelled":
                if mode == "cancelled_replaced_then_green_same_source":
                    send_json({"workflow_runs": [{"id": 198, "workflow_id": "promote-dev.yaml", "prettyref": "main", "status": "cancelled", "created": "2099-01-01T00:00:00Z"}]})
                else:
                    send_json({"workflow_runs": []})
            else:
                self.send_response(400); self.end_headers()
        elif p == "/api/v1/repos/codewire/deploy/actions/runs/200/jobs":
            acc_att = 2 if mode in ("replaced_attempt1_then_held_attempt2", "prior_attempt_unreadable") else 1
            send_json([{"id": 201, "name": "Commit one complete dev release", "status": "success", "attempt": 1}, {"id": 202, "name": "Run exact-source Dev acceptance smokes", "status": "success", "attempt": acc_att}])
        elif p == "/api/v1/repos/codewire/deploy/actions/runs/199/jobs":
            send_json([{"id": 1991, "name": "Commit one complete dev release", "status": "success", "attempt": 1}, {"id": 1992, "name": "Run exact-source Dev acceptance smokes", "status": "failure", "attempt": 1}])
        elif p == "/api/v1/repos/codewire/deploy/actions/runs/198/jobs":
            send_json([{"id": 1981, "name": "Commit one complete dev release", "status": "success", "attempt": 1}, {"id": 1982, "name": "Run exact-source Dev acceptance smokes", "status": "cancelled", "attempt": 1}])
        elif p == "/api/v1/repos/codewire/deploy/actions/jobs/201/logs":
            send_text(f"2026-12-03T18:01:00Z Checked out exact Codewire source {sha}\n")
        elif p == "/api/v1/repos/codewire/deploy/actions/jobs/202/logs":
            att = (qs.get("attempt") or ["1"])[0]
            if mode == "prior_attempt_unreadable" and att == "1":
                self.send_response(404); self.end_headers(); return
            if mode == "replaced_attempt1_then_held_attempt2" and att == "1":
                send_text(f"2026-12-03T18:02:00Z Checked out exact Codewire source {sha}\n2026-12-03T18:03:00Z [dev-acceptance] pod-continuity replaced cause=pod\n")
                return
            lines = [f"2026-12-03T18:02:00Z Checked out exact Codewire source {sha}"]
            if mode == "pod_replaced":
                lines.append("2026-12-03T18:03:00Z [dev-acceptance] pod-continuity replaced cause=pod")
            elif mode == "continuity_missing":
                pass
            elif mode == "continuity_not_observed":
                lines.append("2026-12-03T18:03:00Z [dev-acceptance] pod-continuity not-observed reason=no-before")
            elif mode == "continuity_planned":
                lines.append("2026-12-03T18:03:00Z [dev-acceptance] pod-continuity not-observed reason=planned-node-reboot")
            elif mode == "continuity_twice":
                lines.append("2026-12-03T18:03:00Z [dev-acceptance] pod-continuity held")
                lines.append("2026-12-03T18:03:01Z [dev-acceptance] pod-continuity not-observed reason=unavailable")
            else:
                lines.append("2026-12-03T18:03:00Z [dev-acceptance] pod-continuity held")
            send_text("\n".join(lines) + "\n")
        elif p in ("/api/v1/repos/codewire/deploy/actions/jobs/1991/logs", "/api/v1/repos/codewire/deploy/actions/jobs/1981/logs"):
            target_sha = other_sha if mode == "replaced_other_source" else sha
            send_text(f"2026-12-03T17:50:00Z Checked out exact Codewire source {target_sha}\n")
        elif p in ("/api/v1/repos/codewire/deploy/actions/jobs/1992/logs", "/api/v1/repos/codewire/deploy/actions/jobs/1982/logs"):
            send_text("2026-12-03T17:51:00Z [dev-acceptance] pod-continuity replaced cause=generation\n")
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

run_full_mode() {
  local mode="$1"
  printf '%s\n' "$mode" >"$mode_file"
  GITEA_TOKEN=test-token \
  GITHUB_SERVER_URL="http://127.0.0.1:${port}" \
  CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
  CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
    bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --infra-dir "$infra"
}

rm -f "$pair_called"
run_full_mode held >/dev/null \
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

# 9-20. Pod-continuity refusal and acceptance contract (#6095).
expect_refused() {
  local mode="$1" expected_code="$2" out=''
  if out="$(run_full_mode "$mode" 2>&1)"; then
    fail_test "mode $mode was unexpectedly accepted: $out"
  fi
  if [[ "$out" != *"$expected_code"* ]]; then
    fail_test "mode $mode failed without '$expected_code': $out"
  fi
}

expect_refused pod_replaced dev-pod-replaced
expect_refused continuity_missing dev-pod-continuity-not-observed
expect_refused continuity_not_observed dev-pod-continuity-not-observed
expect_refused continuity_planned dev-pod-continuity-not-observed
expect_refused continuity_twice dev-pod-continuity-not-observed
expect_refused replaced_then_green_same_source dev-pod-replaced
expect_refused cancelled_replaced_then_green_same_source dev-pod-replaced
expect_refused replaced_attempt1_then_held_attempt2 dev-pod-replaced
expect_refused prior_attempt_unreadable dev-acceptance-runs-unavailable
expect_refused dev_before_source dev-acceptance-before-source
expect_refused page_full_new dev-acceptance-runs-truncated

# A replaced Pod on another commit, or a full page reaching before this commit, does not refuse.
run_full_mode replaced_other_source >/dev/null \
  || fail_test 'refused candidate because a different source replaced its Pod'
run_full_mode page_full_old >/dev/null \
  || fail_test 'refused candidate when a full failure page reached before the commit'

echo 'test-check-release-readiness: OK (21 cases)'
