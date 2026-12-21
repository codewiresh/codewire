# shellcheck shell=bash
# The managed native smoke's credential steps (#5220), for
# smoke-native-local-environment.sh: an application secret seen through a
# PTY, and the journey steps smoke-credential-claude (#5374),
# smoke-credential-ssh, smoke-credential-github, and smoke-credential-codex
# (#5220 Part B2). Sourced, never run: they use the smoke's state, run_cw,
# die, log and its other helpers.

# Each journey sub-step's own profile: by then the shared one selects
# credentials the broker smoke revoked, and an update refuses a profile like
# that.
CLAUDE_PROFILE_NAME='native-claude'
SMOKE_SSH_PROFILE_NAME='native-ssh'
SMOKE_CODEX_PROFILE_NAME='native-codex'

run_application_secret_pty() {
  local expected="$1" personal_expected="$2" collision_expected="$3" phase="$4" pty_log attempt
  local -a SMOKE_EXTRA_ENVIRONMENT
  pty_log="$SMOKE_ROOT/app-pty-$phase.log"
  managed_cw_environment PATH="$SMOKE_ROOT/bin:/usr/bin:/bin" "${NO_EGRESS_PROXIES[@]}"
  if ! (
    {
      # Wait for the guest shell prompt before typing so cw shell's OSC 7501
      # TTY probe (50 ms window, up to 64 bytes) does not consume the command
      # prefix.
      for ((attempt = 0; attempt < 60; attempt++)); do
        if rg -q ' > ' "$pty_log" 2>/dev/null; then
          break
        fi
        sleep 0.05
      done
      printf 'test -t 0 && test -t 1 && /bin/sh /workspace/fixtures/app-secrets-check.sh %s %s %s %s && printf "app-secret-pty-ok\\n" || exit 77\nexit\n' \
        "$expected" "$personal_expected" "$collision_expected" "$phase"
      # The shell's own `exit` ends the session, and `cw shell` with it.
      # Input stays open until the exact guest receipt, so nothing guesses
      # when the console hop has completed. A plain `cw shell` sends every
      # key to the session, Ctrl-B included, so a Ctrl-B d sent after the
      # receipt was only stray input, and it reached a session that had
      # already exited (#5584).
      for ((attempt = 0; attempt < 400; attempt++)); do
        if rg -q $'^app-secret-pty-ok\r?$' "$pty_log" 2>/dev/null; then
          exit 0
        fi
        sleep 0.05
      done
      exit 1
    } | smoke_cw /usr/bin/timeout --foreground --signal=TERM --kill-after=5s 30s \
      /usr/bin/script -qefc "$CW_BIN shell" "$pty_log"
  ) >"$SMOKE_ROOT/app-pty-$phase.stdout" 2>"$SMOKE_ROOT/app-pty-$phase.stderr"; then
    tail -n 80 "$SMOKE_ROOT/app-pty-$phase.stderr" >&2
    die 'application projection PTY proof failed'
  fi
  cat "$SMOKE_ROOT/app-pty-$phase.stdout" "$SMOKE_ROOT/app-pty-$phase.stderr" >>"$TRANSCRIPT"
  rg -q $'^app-secret-pty-ok\r?$' "$pty_log" || die 'PTY did not confirm the current application projection'
}

# Journey step smoke-credential-claude (#5374, #5220): a local Claude sign-in
# connected through the public command, in use in the guest, revoked while the
# VM runs, then stopped, started and re-enrolled, and in use again. The featured
# build answers the sign-in in process; the step ends revoked, so no delivered
# login is in the guest when the checkpoint is scanned.
readonly CLAUDE_SIGN_IN_NAME='native-broker-claude'
CLAUDE_CREDENTIAL_ID=''
RESTART_START_STDERR=''

# Off a terminal the CLI prints the authorize link on stderr and reads
# `code#state` from stdin to its end: read the state from the link, paste the
# synthetic code with it.
# shellcheck disable=SC2016
readonly CLAUDE_CONNECT_DRIVER='
import signal, subprocess, sys, urllib.parse
command = sys.argv[1:]
child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
# The outer timeout ends this driver with TERM; its cw goes with it.
def stop(signum, frame):
    child.kill()
    child.wait()
    sys.exit(128 + signum)
signal.signal(signal.SIGTERM, stop)
state = None
seen = []
for raw in child.stderr:
    line = raw.decode(errors="replace").strip()
    seen.append(line)
    if line.startswith("https://claude.com/cai/oauth/authorize?"):
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(line).query).get("state", [None])[0]
        break
if not state:
    child.kill()
    sys.stderr.write("no authorize link with a state\n")
    sys.exit(70)
child.stdin.write(f"synthetic-smoke#{state}\n".encode())
child.stdin.close()
try:
    stdout, stderr = child.communicate(timeout=120)
except subprocess.TimeoutExpired:
    child.kill()
    child.communicate()
    sys.stderr.write("the connect did not finish within 120 s\n")
    sys.exit(71)
sys.stdout.buffer.write(stdout)
sys.stderr.write("\n".join(seen) + "\n" + stderr.decode(errors="replace"))
sys.exit(child.returncode)
'

connect_synthetic_claude() {
  local stdout_file stderr_file
  # managed_cw_environment fills it, and smoke_cw reads it, by dynamic scope.
  # shellcheck disable=SC2034
  local -a SMOKE_EXTRA_ENVIRONMENT
  managed_cw_environment PATH="$SMOKE_ROOT/bin:/usr/bin:/bin" "${NO_EGRESS_PROXIES[@]}"
  COMMAND_INDEX=$((COMMAND_INDEX + 1))
  stdout_file="$SMOKE_ROOT/command-$COMMAND_INDEX.stdout"
  stderr_file="$SMOKE_ROOT/command-$COMMAND_INDEX.stderr"
  if ! smoke_cw /usr/bin/timeout --foreground --signal=TERM --kill-after=5s 150s \
    /usr/bin/python3 -I -c "$CLAUDE_CONNECT_DRIVER" "$CW_BIN" credentials --local connect claude \
    --name "$CLAUDE_SIGN_IN_NAME" --yes --output json >"$stdout_file" 2>"$stderr_file"; then
    cat "$stdout_file" "$stderr_file" >>"$TRANSCRIPT"
    tail -n 40 "$stderr_file" >&2
    die 'connecting the synthetic Claude sign-in failed'
  fi
  cat "$stdout_file" "$stderr_file" >>"$TRANSCRIPT"
  LAST_STDOUT="$stdout_file"
  # The smoke reads the last command's stderr, as after run_cw.
  # shellcheck disable=SC2034
  LAST_STDERR="$stderr_file"
}

# One model call from the guest through the loopback Anthropic route, which
# the broker serves with the profile's Claude sign-in: its status, its
# Codewire-Refusal reason, whether the refusal's Fix line names the local
# list, and whether the synthetic reply came back.
# shellcheck disable=SC2016
readonly CLAUDE_GUEST_CALL='
const http = require("http");
const body = JSON.stringify({model: "claude-sonnet-4-6", max_tokens: 64, stream: true,
  messages: [{role: "user", content: "smoke-credential-claude"}]});
const request = http.request({host: "127.0.0.1", port: 38081, path: "/_codewire/anthropic/v1/messages",
  method: "POST", headers: {"content-type": "application/json", "anthropic-version": "2023-06-01",
  "content-length": Buffer.byteLength(body)}}, response => {
  const chunks = [];
  response.on("data", chunk => chunks.push(chunk));
  response.on("end", () => {
    const text = Buffer.concat(chunks).toString("utf8");
    process.stdout.write(JSON.stringify({status: response.statusCode,
      refusal: response.headers["codewire-refusal"] ?? null,
      answered: text.includes("CWCLAUDE21238 broker"),
      fix: text.includes("Fix: in a local VM, run `cw credentials --local list`"),
      leaked: text.includes("cwlocalclaude")}) + "\n");
  });
});
request.setTimeout(60000, () => request.destroy(new Error("timeout")));
request.on("error", () => process.exit(80));
request.end(body);
'

require_claude_call() {
  local expect="$1" phase="$2"
  run_cw run --no-tty -- node -e "$CLAUDE_GUEST_CALL"
  case "$expect" in
    answered)
      jq -e '.status == 200 and .answered and (.leaked | not)' "$LAST_STDOUT" >/dev/null ||
        die "smoke-credential-claude: the Claude sign-in did not serve the guest $phase" ;;
    refused)
      # A hosted Sandbox's refusal, with its local fix (#5593).
      jq -e '.status == 403 and .refusal == "credential_revoked" and .fix and (.answered | not)' \
        "$LAST_STDOUT" >/dev/null ||
        die "smoke-credential-claude: the revoked Claude sign-in was not refused as revoked $phase: $(head -c 300 "$LAST_STDOUT")" ;;
  esac
}

run_claude_sign_in_smoke() {
  log 'smoke-credential-claude: connecting a synthetic Claude sign-in through the public command'
  connect_synthetic_claude
  CLAUDE_CREDENTIAL_ID="$(jq -er '.[0] | select(.provider == "anthropic" and .authentication_kind == "claude_sign_in") | .id' "$LAST_STDOUT")" ||
    die 'smoke-credential-claude: connect did not report one Claude sign-in'
  run_cw credentials --local --profile "$CLAUDE_PROFILE_NAME" set anthropic "id:$CLAUDE_CREDENTIAL_ID"
  run_cw update --local "$NAME" --profile "local:user/$CLAUDE_PROFILE_NAME" --yes
  wait_for_journal_complete || die 'smoke-credential-claude: the profile update left a partial journal'
  log 'smoke-credential-claude: in use (the first call refreshes the sign-in)'
  require_claude_call answered 'in use'
  log 'smoke-credential-claude: revoked while the VM runs'
  run_cw credentials --local revoke "id:$CLAUDE_CREDENTIAL_ID" --yes
  require_claude_call refused 'while the VM runs'
  log 'smoke-credential-claude: stopped and started, still refused'
  restart_failed_environment 'Claude revocation'
  # The start says which credential its agents can't use (#5545).
  rg -qF "! Claude (sign-in) '$CLAUDE_SIGN_IN_NAME' in profile $CLAUDE_PROFILE_NAME is revoked" \
    "$RESTART_START_STDERR" || die 'smoke-credential-claude: the start did not say the sign-in is revoked'
  require_claude_call refused 'after a restart'
  log 'smoke-credential-claude: re-enrolled, in use again'
  connect_synthetic_claude
  [[ "$(jq -er '.[0].id' "$LAST_STDOUT")" == "$CLAUDE_CREDENTIAL_ID" ]] ||
    die 'smoke-credential-claude: re-enrolment did not keep the credential'
  require_claude_call answered 'after re-enrolment'
  # The checkpoint that follows is scanned; no delivered login stays behind.
  run_cw credentials --local revoke "id:$CLAUDE_CREDENTIAL_ID" --yes
  log 'smoke-credential-claude: PASS'
}

# Journey step smoke-credential-ssh (#5220 Part B2): a generated SSH key in a
# dedicated profile, signing through the guest agent, revoked while the VM
# runs (signing refused), stopped and started while still revoked (withheld
# notice printed and signing still refused), then replaced by a newly
# generated key and signing again.
readonly SMOKE_SSH_KEY_NAME_1='smoke-ssh-key-1'
readonly SMOKE_SSH_KEY_NAME_2='smoke-ssh-key-2'
SMOKE_SSH_CREDENTIAL_ID_1=''
SMOKE_SSH_CREDENTIAL_ID_2=''

# Look up the ID and fingerprint of an SSH key by KEY_NAME from `cw credentials
# --local list --output json`, printed as `ID FINGERPRINT`.
smoke_ssh_key_metadata() {
  local key_name="$1"
  run_cw credentials --local list --output json
  jq -er --arg key_name "$key_name" '
    [.[] | select(.provider == "ssh" and .authentication_kind == "ssh_key" and .name == $key_name)]
    | select(length == 1) | .[0]
    | "\(.id) \(.ssh_public_key.fingerprint)"
  ' "$LAST_STDOUT"
}

# Verify SSH signing in the guest through the agent. EXPECT is `signed`
# (checks FINGERPRINT is listed and signing succeeds) or `refused` (signing
# with the previously exported public key must fail).
require_ssh_agent_sign() {
  local expect="$1" phase="$2" fingerprint="${3:-}"
  case "$expect" in
    signed)
      # shellcheck disable=SC2016 # Guest shell expands $1.
      run_cw run --no-tty -- /bin/sh -c '
        set -eu
        keys="$(ssh-add -l)"
        printf "%s\n" "$keys" | grep -qF -- "$1"
        ssh-add -L >/tmp/smoke-ssh.pub
        rm -f /tmp/smoke-ssh.sig
        printf "smoke-credential-ssh\n" | ssh-keygen -Y sign -n smoke -f /tmp/smoke-ssh.pub >/tmp/smoke-ssh.sig
        test -s /tmp/smoke-ssh.sig
      ' smoke-ssh "$fingerprint" ||
        die "smoke-credential-ssh: guest SSH agent signing failed $phase" ;;
    refused)
      # shellcheck disable=SC2016 # Guest shell runs signing check.
      run_cw run --no-tty -- /bin/sh -c '
        if printf "smoke-credential-ssh\n" | ssh-keygen -Y sign -n smoke -f /tmp/smoke-ssh.pub >/dev/null 2>&1; then
          exit 79
        fi
      ' || die "smoke-credential-ssh: revoked SSH key was not refused $phase" ;;
    *) die "smoke-credential-ssh: unknown expectation $expect" ;;
  esac
}

run_ssh_credential_smoke() {
  local fingerprint_1 fingerprint_2
  log 'smoke-credential-ssh: generating an SSH key and attaching its profile'
  run_cw credentials --local generate ssh --name "$SMOKE_SSH_KEY_NAME_1"
  read -r SMOKE_SSH_CREDENTIAL_ID_1 fingerprint_1 < <(smoke_ssh_key_metadata "$SMOKE_SSH_KEY_NAME_1") ||
    die 'smoke-credential-ssh: could not read generated SSH key metadata'
  [[ -n "$SMOKE_SSH_CREDENTIAL_ID_1" && -n "$fingerprint_1" ]] ||
    die 'smoke-credential-ssh: generated SSH key metadata was empty'
  run_cw credentials --local --profile "$SMOKE_SSH_PROFILE_NAME" set ssh "id:$SMOKE_SSH_CREDENTIAL_ID_1"
  run_cw update --local "$NAME" --profile "local:user/$SMOKE_SSH_PROFILE_NAME" --yes
  wait_for_journal_complete || die 'smoke-credential-ssh: the profile update left a partial journal'
  log 'smoke-credential-ssh: in use (guest agent lists public key and signs)'
  require_ssh_agent_sign signed 'in use' "$fingerprint_1"
  log 'smoke-credential-ssh: revoked while the VM runs'
  run_cw credentials --local revoke "id:$SMOKE_SSH_CREDENTIAL_ID_1" --yes
  require_ssh_agent_sign refused 'while the VM runs'
  log 'smoke-credential-ssh: stopped and started, still refused'
  restart_failed_environment 'SSH revocation'
  rg -qF "! SSH key '$SMOKE_SSH_KEY_NAME_1' in profile $SMOKE_SSH_PROFILE_NAME is revoked" \
    "$RESTART_START_STDERR" || die 'smoke-credential-ssh: the start did not say the SSH key is revoked'
  require_ssh_agent_sign refused 'after a restart'
  log 'smoke-credential-ssh: re-enrolled with a new key, in use again'
  run_cw credentials --local generate ssh --name "$SMOKE_SSH_KEY_NAME_2"
  read -r SMOKE_SSH_CREDENTIAL_ID_2 fingerprint_2 < <(smoke_ssh_key_metadata "$SMOKE_SSH_KEY_NAME_2") ||
    die 'smoke-credential-ssh: could not read replacement SSH key metadata'
  [[ -n "$SMOKE_SSH_CREDENTIAL_ID_2" && -n "$fingerprint_2" && "$SMOKE_SSH_CREDENTIAL_ID_2" != "$SMOKE_SSH_CREDENTIAL_ID_1" ]] ||
    die 'smoke-credential-ssh: replacement SSH key metadata was invalid'
  run_cw credentials --local --profile "$SMOKE_SSH_PROFILE_NAME" set ssh "id:$SMOKE_SSH_CREDENTIAL_ID_2"
  run_cw update --local "$NAME" --profile "local:user/$SMOKE_SSH_PROFILE_NAME" --yes
  wait_for_journal_complete || die 'smoke-credential-ssh: the replacement update left a partial journal'
  require_ssh_agent_sign signed 'after re-enrolment' "$fingerprint_2"
  run_cw credentials --local revoke "id:$SMOKE_SSH_CREDENTIAL_ID_2" --yes
  log 'smoke-credential-ssh: PASS'
}

# Journey step smoke-credential-github (#5220 Part B2): the singleton local
# GitHub connection (automatically included in every profile) in use through
# the broker's github-api route, revoked while the VM runs, stopped and
# started while still revoked, then reconnected and serving again with no
# restart.
readonly SMOKE_GITHUB_NAME='native-broker-github'

# One GitHub REST API call from the guest through the loopback broker's
# github-api route (Host: api.github.com): its status, Codewire-Refusal
# header, Fix line, whether the synthetic user login came back, and that no
# synthetic GitHub token canary leaked.
# shellcheck disable=SC2016
readonly GITHUB_GUEST_CALL='
const http = require("http");
const request = http.request({host: "127.0.0.1", port: 38081, path: "/user",
  method: "GET", headers: {"host": "api.github.com",
  "accept": "application/vnd.github+json", "user-agent": "codewire-smoke",
  "x-github-api-version": "2022-11-28"}}, response => {
  const chunks = [];
  response.on("data", chunk => chunks.push(chunk));
  response.on("end", () => {
    const text = Buffer.concat(chunks).toString("utf8");
    let login = null;
    try { login = JSON.parse(text).login ?? null; } catch (_) {}
    process.stdout.write(JSON.stringify({status: response.statusCode,
      refusal: response.headers["codewire-refusal"] ?? null,
      answered: login === "synthetic-smoke",
      fix: text.includes("Fix: in a local VM, run `cw credentials --local list`"),
      leaked: text.includes("cwlocalgithub")}) + "\n");
  });
});
request.setTimeout(60000, () => request.destroy(new Error("timeout")));
request.on("error", () => process.exit(80));
request.end();
'

require_github_call() {
  local expect="$1" phase="$2"
  run_cw run --no-tty -- node -e "$GITHUB_GUEST_CALL"
  case "$expect" in
    answered)
      jq -e '.status == 200 and .answered and (.leaked | not)' "$LAST_STDOUT" >/dev/null ||
        die "smoke-credential-github: the GitHub sign-in did not serve the guest $phase: $(head -c 300 "$LAST_STDOUT")" ;;
    refused)
      # Singleton GitHub slots resolve to UngrantedGitHub::NotConnected on
      # revocation (#6960), which the broker refuses with 403 `denied`; an
      # explicitly bound slot returns 403 `credential_revoked` with a Fix line.
      jq -e '.status == 403 and ((.refusal == "credential_revoked" and .fix) or .refusal == "denied") and (.answered | not) and (.leaked | not)' \
        "$LAST_STDOUT" >/dev/null ||
        die "smoke-credential-github: the revoked GitHub sign-in was not refused as revoked $phase: $(head -c 300 "$LAST_STDOUT")" ;;
    *) die "smoke-credential-github: unknown expectation $expect" ;;
  esac
}

run_github_credential_smoke() {
  log 'smoke-credential-github: in use through the broker github-api route'
  require_github_call answered 'in use'
  log 'smoke-credential-github: revoked while the VM runs'
  run_cw credentials --local revoke "id:$GITHUB_CREDENTIAL_ID" --yes
  require_github_call refused 'while the VM runs'
  log 'smoke-credential-github: stopped and started, still refused'
  restart_failed_environment 'GitHub revocation'
  require_github_call refused 'after a restart'
  log 'smoke-credential-github: re-enrolled, restarting so the VM projects GitHub again'
  run_cw credentials --local connect github --name "$SMOKE_GITHUB_NAME" --yes --output json
  [[ "$(jq -er '.[0] | select(.provider == "github" and .authentication_kind == "oauth") | .id' "$LAST_STDOUT")" == "$GITHUB_CREDENTIAL_ID" ]] ||
    die 'smoke-credential-github: re-enrolment did not keep the singleton GitHub credential'
  # A VM booted while singleton GitHub is revoked does not reserve GitHub's
  # client projection (#6960), so re-enrolling GitHub takes effect on the next
  # boot rather than live broker replacement.
  restart_failed_environment 'GitHub re-enrolment'
  require_github_call answered 'after re-enrolment'
  run_cw credentials --local revoke "id:$GITHUB_CREDENTIAL_ID" --yes
  log 'smoke-credential-github: PASS'
}

# Journey step smoke-credential-codex (#5220 Part B2): a synthetic Codex
# sign-in connected through the public command into its own profile, in use
# in the guest, revoked while the VM runs, stopped and started while still
# revoked (withheld notice printed and request still refused), then
# re-enrolled and serving again with no restart.
readonly SMOKE_CODEX_SIGN_IN_NAME='smoke-broker-codex'
SMOKE_CODEX_CREDENTIAL_ID=''

# One Codex responses call from the guest through the loopback broker route:
# its status, Codewire-Refusal header, Fix line, whether the synthetic reply
# came back, and that no synthetic Codex access/refresh token canary leaked.
# shellcheck disable=SC2016
readonly CODEX_GUEST_CALL='
const http = require("http");
const body = JSON.stringify({model: "codewire-synthetic", input: "smoke-credential-codex", stream: true});
const request = http.request({host: "127.0.0.1", port: 38081, path: "/v1/responses",
  method: "POST", headers: {"content-type": "application/json",
  "content-length": Buffer.byteLength(body),
  "authorization": "Bearer guest-supplied-bearer-must-not-pass"}}, response => {
  const chunks = [];
  response.on("data", chunk => chunks.push(chunk));
  response.on("end", () => {
    const text = Buffer.concat(chunks).toString("utf8");
    process.stdout.write(JSON.stringify({status: response.statusCode,
      refusal: response.headers["codewire-refusal"] ?? null,
      answered: text.includes("CWCODEX149 broker"),
      fix: text.includes("Fix: in a local VM, run `cw credentials --local list`"),
      leaked: text.includes("cwlocalbroker") || text.includes("cwlocalrefresh")}) + "\n");
  });
});
request.setTimeout(60000, () => request.destroy(new Error("timeout")));
request.on("error", () => process.exit(80));
request.end(body);
'

require_codex_call() {
  local expect="$1" phase="$2"
  run_cw run --no-tty -- node -e "$CODEX_GUEST_CALL"
  case "$expect" in
    answered)
      jq -e '.status == 200 and .answered and (.leaked | not)' "$LAST_STDOUT" >/dev/null ||
        die "smoke-credential-codex: the Codex sign-in did not serve the guest $phase: $(head -c 300 "$LAST_STDOUT")" ;;
    refused)
      jq -e '.status == 403 and .refusal == "credential_revoked" and .fix and (.answered | not) and (.leaked | not)' \
        "$LAST_STDOUT" >/dev/null ||
        die "smoke-credential-codex: the revoked Codex sign-in was not refused as revoked $phase: $(head -c 300 "$LAST_STDOUT")" ;;
    *) die "smoke-credential-codex: unknown expectation $expect" ;;
  esac
}

run_codex_credential_smoke() {
  log 'smoke-credential-codex: connecting a synthetic Codex sign-in through the public command'
  run_cw credentials --local connect codex --name "$SMOKE_CODEX_SIGN_IN_NAME" --yes --output json
  SMOKE_CODEX_CREDENTIAL_ID="$(jq -er '.[0] | select(.provider == "openai" and .authentication_kind == "oauth") | .id' "$LAST_STDOUT")" ||
    die 'smoke-credential-codex: connect did not report one Codex sign-in'
  run_cw credentials --local --profile "$SMOKE_CODEX_PROFILE_NAME" set codex "id:$SMOKE_CODEX_CREDENTIAL_ID"
  run_cw update --local "$NAME" --profile "local:user/$SMOKE_CODEX_PROFILE_NAME" --yes
  wait_for_journal_complete || die 'smoke-credential-codex: the profile update left a partial journal'
  log 'smoke-credential-codex: in use (the first call refreshes the sign-in)'
  require_codex_call answered 'in use'
  log 'smoke-credential-codex: revoked while the VM runs'
  run_cw credentials --local revoke "id:$SMOKE_CODEX_CREDENTIAL_ID" --yes
  require_codex_call refused 'while the VM runs'
  log 'smoke-credential-codex: stopped and started, still refused'
  restart_failed_environment 'Codex revocation'
  rg -qF "! Codex '$SMOKE_CODEX_SIGN_IN_NAME' in profile $SMOKE_CODEX_PROFILE_NAME is revoked" \
    "$RESTART_START_STDERR" || die 'smoke-credential-codex: the start did not say the sign-in is revoked'
  require_codex_call refused 'after a restart'
  log 'smoke-credential-codex: re-enrolled, in use again'
  run_cw credentials --local connect codex --name "$SMOKE_CODEX_SIGN_IN_NAME" --yes --output json
  [[ "$(jq -er '.[0].id' "$LAST_STDOUT")" == "$SMOKE_CODEX_CREDENTIAL_ID" ]] ||
    die 'smoke-credential-codex: re-enrolment did not keep the credential'
  require_codex_call answered 'after re-enrolment'
  # The checkpoint that follows is scanned; no active login stays behind.
  run_cw credentials --local revoke "id:$SMOKE_CODEX_CREDENTIAL_ID" --yes
  log 'smoke-credential-codex: PASS'
}

# Remove profiles and credentials created by the per-kind journey sub-steps so
# the teardown checks see an empty credential list and only the default profile.
cleanup_smoke_credential_substeps() {
  if [[ -n "$CLAUDE_CREDENTIAL_ID" ]]; then
    run_cw credentials --local --profile "$CLAUDE_PROFILE_NAME" delete --yes
    run_cw credentials --local delete "id:$CLAUDE_CREDENTIAL_ID" --yes
  fi
  if [[ -n "$SMOKE_SSH_CREDENTIAL_ID_1" || -n "$SMOKE_SSH_CREDENTIAL_ID_2" ]]; then
    run_cw credentials --local --profile "$SMOKE_SSH_PROFILE_NAME" delete --yes
    [[ -z "$SMOKE_SSH_CREDENTIAL_ID_1" ]] || run_cw credentials --local delete "id:$SMOKE_SSH_CREDENTIAL_ID_1" --yes
    [[ -z "$SMOKE_SSH_CREDENTIAL_ID_2" ]] || run_cw credentials --local delete "id:$SMOKE_SSH_CREDENTIAL_ID_2" --yes
  fi
  if [[ -n "$SMOKE_CODEX_CREDENTIAL_ID" ]]; then
    run_cw credentials --local --profile "$SMOKE_CODEX_PROFILE_NAME" delete --yes
    run_cw credentials --local delete "id:$SMOKE_CODEX_CREDENTIAL_ID" --yes
  fi
}
