#!/usr/bin/env bash
# Hermetic tests for scripts/ci/release/check-release-readiness.sh (#6990).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly SCRIPT="$ROOT/scripts/ci/release/check-release-readiness.sh"
readonly ATOMIC_BUNDLE_SCRIPT="$ROOT/scripts/ci/release/verify-dev-atomic-bundle.py"
readonly CANARY_SCRIPT="$ROOT/scripts/ci/release/check-reliability-canary-health.py"
readonly SWEEP_RECEIPT_SCRIPT="$ROOT/scripts/ci/receipts/verify-dev-benchmark-sweep-receipt.py"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

repo="$tmp/repo"
mkdir -p "$repo/scripts/ci/release" "$repo/scripts/ci/receipts" "$repo/crates/codewire-server-core/migrations"
install -m 0755 "$SCRIPT" "$repo/scripts/ci/release/check-release-readiness.sh"
install -m 0755 "$ATOMIC_BUNDLE_SCRIPT" "$repo/scripts/ci/release/verify-dev-atomic-bundle.py"
install -m 0755 "$CANARY_SCRIPT" "$repo/scripts/ci/release/check-reliability-canary-health.py"
install -m 0755 "$SWEEP_RECEIPT_SCRIPT" "$repo/scripts/ci/receipts/verify-dev-benchmark-sweep-receipt.py"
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

# Stub workspace-image-pin.py, check-runtime-image-pins.py, and verify-release-support-pair.sh.
pin_ok="$tmp/pin-ok.py"
pin_fail="$tmp/pin-fail.py"
runtime_pins_ok="$tmp/runtime-pins-ok.py"
runtime_pins_stale="$tmp/runtime-pins-stale.py"
pair_ok="$tmp/pair-ok.sh"
pair_fail="$tmp/pair-fail.sh"
pair_called="$tmp/pair-called"
printf '#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n' >"$pin_ok"
printf '#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n' >"$pin_fail"
printf '#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n' >"$runtime_pins_ok"
cat >"$runtime_pins_stale" <<'PY'
#!/usr/bin/env python3
import sys
if "--allow-stale" in sys.argv:
    print("runtime-pins: WARN: stale runtime pin bypassed", file=sys.stderr)
    sys.exit(0)
print("runtime-pins: FAIL: stale runtime pin (runtime-pin-stale)", file=sys.stderr)
sys.exit(1)
PY
printf '#!/usr/bin/env bash\nprintf "called\\n" >>"%s"\nexit 0\n' "$pair_called" >"$pair_ok"
printf '#!/usr/bin/env bash\nprintf "called\\n" >>"%s"\nexit 1\n' "$pair_called" >"$pair_fail"
chmod 0755 "$pin_ok" "$pin_fail" "$runtime_pins_ok" "$runtime_pins_stale" "$pair_ok" "$pair_fail"
export CHECK_RELEASE_RUNTIME_PINS_TOOL="$runtime_pins_ok"

sweep_pass="$tmp/dev-sweep-pass.json"
python3 - "$sweep_pass" "$main_sha" <<'PY'
import json, sys
from pathlib import Path
out_path, sha = Path(sys.argv[1]), sys.argv[2]
out_path.write_text(
    json.dumps(
        {
            "schema_version": 1,
            "target": "dev",
            "source_sha": sha,
            "status": "pass",
            "suites_total": 19,
            "suites_passed": 19,
            "suites_failed": 0,
            "suites_skipped": 0,
            "recorded_at": "2099-01-01T00:00:00Z",
            "suites": [{"name": f"suite-{i:02d}", "status": "pass"} for i in range(1, 20)],
        }
    ) + "\n",
    encoding="utf-8",
)
PY
export CHECK_RELEASE_DEV_SWEEP_RECEIPT="$sweep_pass"

infra="$tmp/infra"
mkdir -p "$infra/scripts/sql"
printf "WITH pinned(version,checksum) AS (VALUES (1,'%s'))\n" "$mig1_sha" \
  >"$infra/scripts/sql/codewire-dev-credential-database-preflight.sql"

fail_test() {
  printf 'test-check-release-readiness: FAIL: %s\n' "$*" >&2
  exit 1
}

wait_for_port_file() {
  local pid="$1" port_file="$2" log_file="$3" label="$4"
  local attempt port=''
  for ((attempt = 0; attempt < 600; attempt++)); do
    if [[ -s "$port_file" ]]; then
      port="$(<"$port_file")"
      if [[ "$port" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "$port"
        return 0
      fi
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.05
  done
  if [[ -s "$log_file" ]]; then
    printf 'test-check-release-readiness: %s stderr:\n' "$label" >&2
    cat "$log_file" >&2
  fi
  if ! kill -0 "$pid" 2>/dev/null; then
    fail_test "$label exited before writing port file"
  fi
  fail_test "timed out waiting for $label port file"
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
server_log="$tmp/mock-forgejo.stderr"
printf 'held\n' >"$mode_file"
python3 - "$port_file" "$mode_file" "$main_sha" 2>"$server_log" <<'PY' &
import http.server, json, os, sys, urllib.parse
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
            if mode == "atomic_v2_api":
                send_text(
                    f"2026-12-03T18:01:00Z Checked out exact Codewire source {sha}\n"
                    f"2026-12-03T18:01:30Z [promote-dev] atomically promoted source {sha} as deploy commit {'a' * 40}\n"
                )
            else:
                send_text(f"2026-12-03T18:01:00Z Checked out exact Codewire source {sha}\n")
        elif p == "/api/v1/repos/codewire/deploy/raw/environments/dev/release.json":
            ref = (qs.get("ref") or [""])[0]
            v2_path = os.path.join(os.path.dirname(port_file), "dev-release-v2-valid.json")
            if mode == "atomic_v2_api" and ref == "a" * 40 and os.path.isfile(v2_path):
                with open(v2_path) as rf:
                    send_text(rf.read())
            else:
                self.send_response(404); self.end_headers()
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
port_tmp = f"{port_file}.tmp"
with open(port_tmp, "w") as f:
    f.write(f"{srv.server_address[1]}\n")
os.replace(port_tmp, port_file)
srv.serve_forever()
PY
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; rm -rf -- "$tmp"' EXIT
port="$(wait_for_port_file "$server_pid" "$port_file" "$server_log" 'mock Forgejo API')"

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

# 22-28. Production/Dev reliability canary health gate (#7979).
prom_port_file="$tmp/prom-port"
prom_mode_file="$tmp/prom-mode"
prom_log="$tmp/mock-prom.stderr"
printf 'healthy\n' >"$prom_mode_file"
python3 - "$prom_port_file" "$prom_mode_file" 2>"$prom_log" <<'PY' &
import http.server, json, os, sys, urllib.parse
port_file, mode_file = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        with open(mode_file) as f:
            mode = f.read().strip()
        if mode == "down":
            self.send_response(503); self.end_headers(); return
        parsed = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        def send_json(obj):
            body = json.dumps(obj).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
        if parsed.path == "/api/v1/alerts":
            alerts = []
            if mode == "alert_down":
                alerts.append({"state": "firing", "labels": {"alertname": "CodewireReliabilityCanaryDown"}})
            elif mode == "alert_warm_empty":
                alerts.append({"state": "firing", "labels": {"alertname": "CodewireDirectWarmPoolEmpty", "cluster": "prod-eu-1", "shape": "small"}})
            elif mode == "alert_cold_fallback":
                alerts.append({"state": "firing", "labels": {"alertname": "CodewireWarmPoolColdFallbackHigh", "cluster": "prod-eu-1"}})
            elif mode == "alert_edge_divergence":
                alerts.append({"state": "firing", "labels": {"alertname": "CodewireEdgeOriginDivergence", "target": "prod"}})
            elif mode == "alert_dev_create_slow":
                alerts.append({"state": "firing", "labels": {"alertname": "CodewireReliabilityCanaryDevCreateSlow", "target": "dev"}})
            elif mode == "recent_failure":
                alerts.append({"state": "firing", "labels": {"alertname": "CodewireReliabilityCanarySingleFailure", "outcome": "create_timeout"}})
            send_json({"status": "success", "data": {"alerts": alerts}})
        elif parsed.path == "/api/v1/query":
            q = (qs.get("query") or [""])[0]
            if "last_run_timestamp_seconds" in q:
                is_dev = 'target="dev"' in q
                if (not is_dev and mode == "stale") or (is_dev and mode == "dev_stale"):
                    send_json({"status": "success", "data": {"result": [{"metric": {}, "value": [0, "420"]}]}})
                elif (not is_dev and mode == "missing_tick") or (is_dev and mode == "dev_missing_tick"):
                    send_json({"status": "success", "data": {"result": []}})
                else:
                    send_json({"status": "success", "data": {"result": [{"metric": {}, "value": [0, "25"]}]}})
            elif "checks_total" in q:
                is_dev = 'target="dev"' in q
                if (not is_dev and mode == "recent_failure") or (is_dev and mode == "dev_recent_failure"):
                    send_json({"status": "success", "data": {"result": [{"metric": {"outcome": "create_timeout"}, "value": [0, "3"]}]}})
                elif mode == "both_recent_failure":
                    send_json({"status": "success", "data": {"result": [{"metric": {"outcome": "create_timeout"}, "value": [0, "2"]}]}})
                else:
                    send_json({"status": "success", "data": {"result": [{"metric": {"outcome": "create_timeout"}, "value": [0, "0"]}]}})
            else:
                self.send_response(404); self.end_headers()
        else:
            self.send_response(404); self.end_headers()
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
port_tmp = f"{port_file}.tmp"
with open(port_tmp, "w") as f:
    f.write(f"{srv.server_address[1]}\n")
os.replace(port_tmp, port_file)
srv.serve_forever()
PY
prom_pid=$!
trap 'kill "$server_pid" "$prom_pid" 2>/dev/null || true; rm -rf -- "$tmp"' EXIT
prom_port="$(wait_for_port_file "$prom_pid" "$prom_port_file" "$prom_log" 'mock Prometheus API')"

run_canary_mode() {
  local pmode="$1"
  shift
  printf '%s\n' "$pmode" >"$prom_mode_file"
  CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
  CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
    bash "$repo/scripts/ci/release/check-release-readiness.sh" \
      --commit "$main_sha" --skip-dev-receipt --infra-dir "$infra" \
      --prom-url "http://127.0.0.1:${prom_port}" "$@"
}

run_canary_mode healthy >/dev/null \
  || fail_test 'expected healthy canary check to pass'

for pair in \
  'alert_down:canary-alert-firing' \
  'alert_warm_empty:canary-alert-firing' \
  'alert_cold_fallback:canary-alert-firing' \
  'alert_edge_divergence:canary-alert-firing' \
  'alert_dev_create_slow:canary-alert-firing' \
  'stale:canary-stale' \
  'missing_tick:canary-stale' \
  'dev_stale:canary-dev-stale' \
  'dev_missing_tick:canary-dev-stale' \
  'recent_failure:canary-alert-firing' \
  'dev_recent_failure:canary-dev-recent-failure' \
  'down:canary-prometheus-unavailable'; do
  pmode="${pair%%:*}"
  expected_code="${pair#*:}"
  if out="$(run_canary_mode "$pmode" 2>&1)"; then
    fail_test "canary mode $pmode was unexpectedly accepted: $out"
  fi
  if [[ "$out" != *"$expected_code"* ]]; then
    fail_test "canary mode $pmode failed without '$expected_code': $out"
  fi
done

run_canary_mode recent_failure --allow-recent-canary-failure >/dev/null \
  || fail_test 'expected --allow-recent-canary-failure to bypass SingleFailure + recent non-ok count'

run_canary_mode dev_recent_failure --allow-recent-dev-canary-failure >/dev/null \
  || fail_test 'expected --allow-recent-dev-canary-failure to bypass Dev recent non-ok count'

if out="$(run_canary_mode both_recent_failure --allow-recent-dev-canary-failure 2>&1)"; then
  fail_test "expected --allow-recent-dev-canary-failure to still block Production recent failure: $out"
fi

if out="$(run_canary_mode alert_down --allow-recent-canary-failure 2>&1)"; then
  fail_test "expected --allow-recent-canary-failure to still block CodewireReliabilityCanaryDown: $out"
fi

# 37-43. ComputeSDK-parity Dev rollout-soak summary gate (#8068).
soak_pass="$tmp/soak-pass.json"
cat >"$soak_pass" <<'JSON'
{
  "gate": {
    "ok": true,
    "total_runs": 6,
    "passed_runs": 6,
    "failed_runs": 0,
    "failure_counts": {"step_timeout": 0, "TypeError": 0, "probe_failed": 0, "cleanup_failed": 0},
    "cleanup_failures": 0,
    "pending_cleanups": 0,
    "p50_create_ms": 1400,
    "p95_create_ms": 2200,
    "p99_create_ms": 2600,
    "max_create_ms": 2600,
    "inline_fallback_count": 0,
    "p99_create_budget_ms": 10000,
    "reasons": []
  },
  "iterations": []
}
JSON

run_canary_mode healthy --dev-soak-summary "$soak_pass" >/dev/null \
  || fail_test 'expected passing --dev-soak-summary to pass'

for case_spec in \
  'fail_step_timeout:{"ok":false,"total_runs":5,"failed_runs":1,"cleanup_failures":0,"pending_cleanups":0,"p99_create_ms":2000,"p99_create_budget_ms":10000,"reasons":["failures_nonzero(1:step_timeout=1)"]}:dev-rollout-soak-failed' \
  'fail_p99:{"ok":false,"total_runs":5,"failed_runs":0,"cleanup_failures":0,"pending_cleanups":0,"p99_create_ms":11200,"p99_create_budget_ms":10000,"reasons":["p99_create_exceeded(11200ms>10000ms)"]}:dev-rollout-soak-failed' \
  'fail_pending_cleanup:{"ok":true,"total_runs":5,"failed_runs":0,"cleanup_failures":0,"pending_cleanups":1,"p99_create_ms":2000,"p99_create_budget_ms":10000,"reasons":[]}:dev-rollout-soak-failed' \
  'fail_zero_runs:{"ok":true,"total_runs":0,"failed_runs":0,"cleanup_failures":0,"pending_cleanups":0,"p99_create_ms":0,"p99_create_budget_ms":10000,"reasons":[]}:dev-rollout-soak-failed'; do
  cname="${case_spec%%:*}"
  rest="${case_spec#*:}"
  expected_code="${rest##*:}"
  gate_json="${rest%:*}"
  cfile="$tmp/${cname}.json"
  printf '{"gate":%s,"iterations":[]}\n' "$gate_json" >"$cfile"
  if out="$(run_canary_mode healthy --dev-soak-summary "$cfile" 2>&1)"; then
    fail_test "soak summary case $cname was unexpectedly accepted: $out"
  fi
  if [[ "$out" != *"$expected_code"* ]]; then
    fail_test "soak summary case $cname failed without '$expected_code': $out"
  fi
done

if out="$(run_canary_mode healthy --dev-soak-summary "$tmp/nonexistent-soak.json" 2>&1)"; then
  fail_test "missing soak summary was unexpectedly accepted: $out"
fi
if [[ "$out" != *'dev-rollout-soak-invalid'* ]]; then
  fail_test "missing soak summary failed without 'dev-rollout-soak-invalid': $out"
fi

# 44-46. Stale cw-metal-worker / pod-runtime image pin gate (#8109).
if out="$(CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
   CHECK_RELEASE_RUNTIME_PINS_TOOL="$runtime_pins_stale" \
   CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_fail" \
   bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --dry-run-precheck 2>&1)"; then
  fail_test "accepted stale runtime pins in dry-run precheck: $out"
fi
if [[ "$out" != *'runtime-pin-stale'* ]]; then
  fail_test "stale runtime pin failed without 'runtime-pin-stale': $out"
fi

CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_RUNTIME_PINS_TOOL="$runtime_pins_stale" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_fail" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --dry-run-precheck --allow-stale-runtime-pins >/dev/null 2>&1 \
  || fail_test 'expected --allow-stale-runtime-pins to allow stale runtime pins in dry-run precheck'

if out="$(CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
   CHECK_RELEASE_RUNTIME_PINS_TOOL="$runtime_pins_stale" \
   CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
   bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --skip-dev-receipt --no-infra 2>&1)"; then
  fail_test "accepted stale runtime pins in full mode: $out"
fi
if [[ "$out" != *'runtime-pin-stale'* ]]; then
  fail_test "stale runtime pin in full mode failed without 'runtime-pin-stale': $out"
fi

# 47-55. Fail-closed exact-SHA Dev 19-suite benchmark sweep receipt gate.
unset CHECK_RELEASE_DEV_SWEEP_RECEIPT

if out="$(CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
   CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
   bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --skip-dev-receipt --no-infra 2>&1)"; then
  fail_test "accepted full mode without Dev sweep receipt: $out"
fi
if [[ "$out" != *'dev-sweep-receipt-missing'* ]]; then
  fail_test "missing Dev sweep receipt failed without 'dev-sweep-receipt-missing': $out"
fi

CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --skip-dev-receipt --no-infra --dev-sweep-receipt "$sweep_pass" >/dev/null \
  || fail_test 'expected valid exact-SHA 19-suite Dev sweep receipt to pass'

CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --skip-dev-receipt --no-infra --skip-dev-sweep-receipt >/dev/null \
  || fail_test 'expected --skip-dev-sweep-receipt to bypass sweep receipt gate'

if out="$(CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
   CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
   bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --skip-dev-receipt --no-infra --dev-sweep-receipt "$tmp/nonexistent-sweep.json" 2>&1)"; then
  fail_test "accepted nonexistent Dev sweep receipt path: $out"
fi
if [[ "$out" != *'dev-sweep-receipt-missing'* ]]; then
  fail_test "nonexistent Dev sweep receipt failed without 'dev-sweep-receipt-missing': $out"
fi

for bad_case in \
  "wrong_sha:dev-sweep-receipt-sha-mismatch:{\"schema_version\":1,\"target\":\"dev\",\"source_sha\":\"0000000000000000000000000000000000000000\",\"status\":\"pass\",\"suites_total\":19,\"suites_passed\":19,\"suites_failed\":0,\"suites_skipped\":0,\"recorded_at\":\"2099-01-01T00:00:00Z\"}" \
  "wrong_target:dev-sweep-receipt-wrong-target:{\"schema_version\":1,\"target\":\"prod\",\"source_sha\":\"${main_sha}\",\"status\":\"pass\",\"suites_total\":19,\"suites_passed\":19,\"suites_failed\":0,\"suites_skipped\":0,\"recorded_at\":\"2099-01-01T00:00:00Z\"}" \
  "too_few_suites:dev-sweep-receipt-incomplete:{\"schema_version\":1,\"target\":\"dev\",\"source_sha\":\"${main_sha}\",\"status\":\"pass\",\"suites_total\":18,\"suites_passed\":18,\"suites_failed\":0,\"suites_skipped\":0,\"recorded_at\":\"2099-01-01T00:00:00Z\"}" \
  "suite_failed:dev-sweep-receipt-failed:{\"schema_version\":1,\"target\":\"dev\",\"source_sha\":\"${main_sha}\",\"status\":\"pass\",\"suites_total\":19,\"suites_passed\":18,\"suites_failed\":1,\"suites_skipped\":0,\"recorded_at\":\"2099-01-01T00:00:00Z\"}" \
  "before_source:dev-sweep-receipt-before-source:{\"schema_version\":1,\"target\":\"dev\",\"source_sha\":\"${main_sha}\",\"status\":\"pass\",\"suites_total\":19,\"suites_passed\":19,\"suites_failed\":0,\"suites_skipped\":0,\"recorded_at\":\"2000-01-01T00:00:00Z\"}"; do
  bname="${bad_case%%:*}"
  rest="${bad_case#*:}"
  bcode="${rest%%:*}"
  bjson="${rest#*:}"
  bfile="$tmp/sweep-${bname}.json"
  printf '%s\n' "$bjson" >"$bfile"
  if out="$(CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
     CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
     bash "$repo/scripts/ci/release/check-release-readiness.sh" --commit "$main_sha" --skip-dev-receipt --no-infra --dev-sweep-receipt "$bfile" 2>&1)"; then
    fail_test "bad Dev sweep receipt case $bname was unexpectedly accepted: $out"
  fi
  if [[ "$out" != *"$bcode"* ]]; then
    fail_test "bad Dev sweep receipt case $bname failed without '$bcode': $out"
  fi
done

# 56-65. Atomic schemaVersion 2 Dev release record bypasses stale bot pin PRs (#8904).
main_tree="$(git -C "$repo" rev-parse "${main_sha}^{tree}")"
atomic_v2_valid="$tmp/dev-release-v2-valid.json"
python3 - "$atomic_v2_valid" "$main_sha" "$main_tree" <<'PY'
import json, sys
from pathlib import Path
out_path, sha, tree = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
repos = {
    "dashboard": "registry.example.invalid/codewire/dashboard",
    "derp": "registry.example.invalid/codewire/derp",
    "daemon": "registry.example.invalid/codewire/daemon",
    "services": "registry.example.invalid/codewire/services",
    "mesh": "registry.example.invalid/codewire/mesh",
    "pod-runtime": "registry.example.invalid/codewire/pod-runtime",
    "cw-metal-worker": "registry.example.invalid/codewire/metal-worker",
    "cw-egress": "registry.example.invalid/codewire/egress",
    "kvm-device-plugin": "registry.example.invalid/codewire/kvm-device-plugin",
    "workspace": "registry.example.invalid/codewire/workspace",
    "workspace-disk": "registry.example.invalid/codewire/workspace-disk",
}
images = {}
for idx, (comp, repo_url) in enumerate(repos.items(), start=1):
    hex_char = f"{idx:x}"
    entry = {
        "repository": repo_url,
        "digest": f"sha256:{hex_char * 64}",
        "inputFingerprint": hex_char * 64,
        "builtFromSha": sha,
        "osScan": (
            {"status": "not-applicable", "scanner": "none", "dbBuilt": None}
            if comp == "workspace-disk"
            else {
                "status": "pass",
                "scanner": "47a53e3035dbbd040f3249bd2ac858617a7c8fd7",
                "dbBuilt": "2026-12-29T06:20:37Z",
            }
        ),
    }
    if comp == "workspace-disk":
        entry["diskMetadata"] = {
            "workspaceImage": f"{repos['workspace']}@sha256:{'a' * 64}",
            "verityRootHash": "b" * 64,
            "veritySalt": "c" * 32,
            "dmVerityRootHash": "d" * 64,
            "dmVerityDataBlocks": 2297229,
        }
    images[comp] = entry

doc = {
    "schemaVersion": 2,
    "manifestDigest": f"sha256:{'f' * 64}",
    "source": {
        "repository": "codewire/codewire",
        "sha": sha,
        "tree": tree,
        "mainCiRun": 144035,
    },
    "images": images,
}
out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
PY

# 56. Valid v2 Dev release record via --dev-release-record passes despite stale bot pins.
CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_RUNTIME_PINS_TOOL="$runtime_pins_stale" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" \
    --commit "$main_sha" --skip-dev-receipt --no-infra --skip-dev-sweep-receipt \
    --dev-release-record "$atomic_v2_valid" >/dev/null \
  || fail_test 'expected valid schemaVersion 2 Dev release record to satisfy runtime pin gate'

# 57. Valid v2 Dev release record via --deploy-dir passes despite stale bot pins.
mock_deploy="$tmp/mock-deploy"
mkdir -p "$mock_deploy/environments/dev"
cp "$atomic_v2_valid" "$mock_deploy/environments/dev/release.json"
CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_RUNTIME_PINS_TOOL="$runtime_pins_stale" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" \
    --commit "$main_sha" --skip-dev-receipt --no-infra --skip-dev-sweep-receipt \
    --deploy-dir "$mock_deploy" >/dev/null \
  || fail_test 'expected valid schemaVersion 2 Dev release record via --deploy-dir to satisfy runtime pin gate'

# 58. Valid v2 Dev release record fetched from Forgejo API in Step 4c passes despite stale bot pins.
printf 'atomic_v2_api\n' >"$mode_file"
GITEA_TOKEN=test-token \
GITHUB_SERVER_URL="http://127.0.0.1:${port}" \
CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_RUNTIME_PINS_TOOL="$runtime_pins_stale" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" \
    --commit "$main_sha" --infra-dir "$infra" --skip-dev-sweep-receipt >/dev/null \
  || fail_test 'expected valid schemaVersion 2 Dev release record fetched via Forgejo API to satisfy runtime pin gate'

# 59-64. Fail-closed rejection of tampered / unscanned / wrong-SHA / v1 Dev release records.
for bad_bundle in \
  "v1_record:doc['schemaVersion']=1" \
  "wrong_sha:doc['source']['sha']='1'*40" \
  "wrong_tree:doc['source']['tree']='2'*40" \
  "missing_pod_runtime:del doc['images']['pod-runtime']" \
  "unscanned_metal_worker:doc['images']['cw-metal-worker']['osScan']['status']='fail'" \
  "unscanned_egress:doc['images']['cw-egress']['osScan']['status']='not-applicable'" \
  "non_harbor_repo:doc['images']['pod-runtime']['repository']='ghcr.io/codewiresh/pod-runtime'" \
  "mismatched_disk_ws:doc['images']['workspace-disk']['diskMetadata']['workspaceImage']='registry.example.invalid/codewire/workspace@sha256:'+'0'*64"; do
  bname="${bad_bundle%%:*}"
  mutation="${bad_bundle#*:}"
  bfile="$tmp/bad-v2-${bname}.json"
  python3 - "$atomic_v2_valid" "$bfile" "$mutation" <<'PY'
import json, sys
from pathlib import Path
doc = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
exec(sys.argv[3], {"doc": doc})
Path(sys.argv[2]).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
PY
  if out="$(CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
     CHECK_RELEASE_RUNTIME_PINS_TOOL="$runtime_pins_stale" \
     CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_ok" \
     bash "$repo/scripts/ci/release/check-release-readiness.sh" \
       --commit "$main_sha" --skip-dev-receipt --no-infra --skip-dev-sweep-receipt \
       --dev-release-record "$bfile" 2>&1)"; then
    fail_test "bad v2 bundle case $bname was unexpectedly accepted: $out"
  fi
  if [[ "$out" != *'runtime-pin-stale'* ]]; then
    fail_test "bad v2 bundle case $bname did not fall back fail-closed to runtime-pin-stale: $out"
  fi
done

# 65. Dry-run precheck defers stale bot pins on commits that publish release-manifest:<sha>.
mkdir -p "$repo/scripts/ci/images"
printf '#!/usr/bin/env python3\n' >"$repo/scripts/ci/images/publish-release-manifest.py"
git -C "$repo" add scripts/ci/images/publish-release-manifest.py
git -C "$repo" -c commit.gpgsign=false commit -q -m "add release manifest publisher"
manifest_sha="$(git -C "$repo" rev-parse HEAD)"
CHECK_RELEASE_WORKSPACE_PIN_TOOL="$pin_ok" \
CHECK_RELEASE_RUNTIME_PINS_TOOL="$runtime_pins_stale" \
CHECK_RELEASE_SUPPORT_PAIR_TOOL="$pair_fail" \
  bash "$repo/scripts/ci/release/check-release-readiness.sh" \
    --commit "$manifest_sha" --dry-run-precheck >/dev/null \
  || fail_test 'expected dry-run precheck to defer stale runtime pins on atomic-manifest commits'

echo 'test-check-release-readiness: OK (65 cases)'
