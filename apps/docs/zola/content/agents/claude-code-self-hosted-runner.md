---
title: Claude Code's self-hosted runner
description: Run each Claude Code self-hosted session in its own Codewire cloud sandbox with restricted egress, created on demand by the orchestrator hook and removed when the runner exits.
updated: 2026-12-06
weight: 5
---

Claude Code's self-hosted runner executes Claude Code cloud sessions on your own compute. An **orchestrator** polls Anthropic for queued sessions and invokes a `spawn-runner` hook for each work order; the hook starts a disposable runner that claims the session and exits when it finishes.

With Codewire, `hooks/spawn-runner` creates one cloud sandbox per session from a warm pool, attaches a restricted egress policy, copies the single-use work order into the sandbox, launches `claude self-hosted-runner --capacity 1` in a detached session, and removes the sandbox automatically when the runner exits.

{% aside(kind="note") %}
Run `claude self-hosted-runner orchestrator` and `hooks/spawn-runner` on a machine you control—not inside a sandbox. That host holds your two long-lived credentials: Claude Code's environment key and `CODEWIRE_API_KEY`. Neither enters any runner sandbox; each sandbox receives only its single-use work order and runs with `--no-profile`.
{% end %}

## Before you start

- `cw` signed in on the orchestrator machine with a Codewire API key (`CODEWIRE_API_KEY`; see [API keys](@/organizations/api-keys.md)).
- `jq` installed on the orchestrator machine.
- `claude` (Claude Code CLI with the `self-hosted-runner` subcommand) installed on the orchestrator machine.
- A Claude Code self-hosted environment key from Anthropic (`claude.ai/admin-settings/cloud-environments`, under **Self-hosted environments**—not a Claude Console key), saved in a `0600` file such as `~/.config/claude-runner/secret`.
- Organization owner or admin role (once) to create the cloud egress policy.

## 1. Create a restricted cloud egress policy

Anthropic recommends default-deny outbound networking for self-hosted runners, allowing `api.anthropic.com` and blocking cloud metadata endpoints. Codewire always blocks `169.254.169.254`, private, loopback, and link-local addresses under every [egress policy](@/secrets/egress.md).

Create a cloud policy starting from `locked` that allows `api.anthropic.com`:

```sh
cw --cloud policy create claude-runner --allow api.anthropic.com
cw --cloud policy check claude-runner api.anthropic.com:443
cw --cloud policy check claude-runner example.com:443
cw --cloud policy check claude-runner 169.254.169.254:80
```

```text
Created network policy claude-runner · rev 1
  Allows: api.anthropic.com (22, 80, 443)
Allowed: api.anthropic.com:443 by claude-runner rev 1, when the name answers public addresses
Refused: example.com:443 by claude-runner rev 1 (name not allowed)
Refused: 169.254.169.254:80 by claude-runner rev 1 (protected address)
```

Add extra destinations only if your sessions need them:

- `downloads.claude.ai` if you want each fresh sandbox to download the latest native Claude Code release on first start. When `downloads.claude.ai` is blocked, Codewire's `/opt/codewire/agents/upgrade/claude` wrapper logs the failed update check and falls back to the pre-installed Claude Code binary (`2.1.332` in the default `workspace` image).
- `github.com,api.github.com` (or your Git forge and package registries) if sessions clone repositories directly instead of using Anthropic's relay.

Inspect any blocked connection from a running runner sandbox with `cw --cloud policy log ENV`. Cloud policies are enforced only on deployments with hosted egress enabled (verify with `cw info ENV`).

## 2. Create `hooks/spawn-runner`

Create a `hooks/` directory and save this executable script as `hooks/spawn-runner` (`chmod +x hooks/spawn-runner`):

```sh
#!/usr/bin/env bash
# Called by `claude self-hosted-runner orchestrator` once per queued session.
set -euo pipefail

POLICY="${CLAUDE_RUNNER_POLICY:-claude-runner}"

# Sanitize the order ID into a valid sandbox name.
raw_id="${CLAUDE_RUNNER_ORDER_ID:?}"
safe_id="$(printf '%s' "$raw_id" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9-' | cut -c1-48)"
name="runner-${safe_id}"

# Idempotency: ignore retries while an active sandbox for this order exists.
# Ignore prior `failed` rows (retained in `cw ls` for 24h) so a retry can recreate.
state="$(cw ls --cloud --output json | jq -r --arg n "$name" '.[] | select(.name == $n) | .state')"
case "$state" in
  running|starting|pending|creating)
    exit 0
    ;;
esac

cw create --cloud --name "$name" --no-file --no-profile --policy "$POLICY" --ttl 9h --yes >/dev/null
cw cp "${CLAUDE_RUNNER_WORK_ORDER_FILE:?}" "$name:/home/codewire/work-order" >/dev/null
cw run --in "$name" --name runner --detach --no-tty -- \
  claude self-hosted-runner --capacity 1 \
    --environment-secret-file /home/codewire/work-order \
    --client-label "$name" \
    --release-idle-session-min 30 \
    --kill-session-after-min 480 >/dev/null

# Remove the sandbox as soon as the runner exits (0 or non-zero) without holding up the hook.
setsid sh -c 'cw wait "$1" --session runner >/dev/null 2>&1; cw rm --cloud --yes "$1" >/dev/null 2>&1' \
  sh "$name" >/dev/null 2>&1 </dev/null &
exit 0
```

What each step does:

| Step | Why |
| --- | --- |
| Sanitize `CLAUDE_RUNNER_ORDER_ID` | Produces a deterministic, valid sandbox name (`runner-<id>`) used as the idempotency key and `--client-label`. |
| Check active state in `cw ls --cloud --output json` | The orchestrator retries failed hooks. Matching only active states (`running`, `starting`, `pending`, `creating`) avoids creating duplicate sandboxes while still retrying after a failed create. |
| `cw create --cloud --no-file --no-profile --policy claude-runner --ttl 9h --yes` | Ignores any local `codewire.yaml`, skips any default credential profile (see [Profile interaction](#profile-interaction-and-github)), applies the egress policy, and sets a 9-hour TTL backstop in case the host watcher stops. |
| `cw cp` the work order | Copies the single-use JWT into `/home/codewire/work-order` before the orchestrator deletes `CLAUDE_RUNNER_WORK_ORDER_FILE` after the hook exits. |
| `cw run --name runner --detach --no-tty` | Starts `claude self-hosted-runner --capacity 1` and returns immediately—typically in ~1 second from a warm pool, well inside the orchestrator's default 60-second `--hook-timeout`. |
| `setsid ... cw wait ...; cw rm --cloud --yes` | Runs detached from the hook process group so the hook exits `0` immediately while the watcher removes the sandbox as soon as the runner exits. |

Redirecting stdout (`>/dev/null`) while leaving stderr intact keeps successful hooks quiet and lets error lines reach stderr, whose tail the orchestrator captures on non-zero exit (`1` retries with backoff; `>= 2` circuit-breaks, and the last stderr line starting with `user-message: ` is surfaced to the session user).

## 3. Start the orchestrator

Export your Codewire API key and start the orchestrator on your host machine:

```sh
export CODEWIRE_API_KEY="cw_..."
claude self-hosted-runner orchestrator \
  --environment-secret-file ~/.config/claude-runner/secret \
  --hooks-dir ./hooks
```

Useful orchestrator flags:

- `--expected-spawn-seconds N` (default `120`): server-side boot lease before a session is re-hinted; Codewire warm-pool sandboxes start in under a second.
- `--hook-concurrency N` (default `4`): maximum concurrent `spawn-runner` hooks.
- `--hook-timeout N` (default `60`): seconds before the orchestrator sends `SIGTERM` to a slow hook.
- `--min-idle N` (default `0`): standby capacity; with Codewire warm pools you can usually leave this at `0`.
- `--health-port PORT` (default `8080`, `0` disables): HTTP `/healthz` listener for readiness checks.

Inspect an active runner sandbox at any time with:

```sh
cw ls --cloud
cw logs runner-ORDER_ID --session runner --follow
cw --cloud policy log runner-ORDER_ID
```

## Profile interaction and GitHub {#profile-interaction-and-github}

**Do not attach a credential profile that contains an `anthropic` slot to a runner sandbox.** When a hosted sandbox has an `anthropic` credential selected, Codewire's [credential proxy](@/secrets/credential-proxy.md) intercepts `api.anthropic.com` and refuses any request that does not carry Codewire's placeholder (`403 selected_credential_only`). Claude Code's self-hosted runner authenticates with its single-use work order JWT instead, so an intercepted `anthropic` slot causes registration to fail with:

```text
RegisterRunner: Access denied (403). Token may be revoked.
```

Because your first cloud profile becomes your default for `cw create`, the hook above passes `--no-profile`.

If you want runner sandboxes to use Codewire's brokered GitHub connection instead of Anthropic's built-in GitHub proxy:

1. Create a cloud [credential profile](@/secrets/credentials.md) with **no `anthropic` slot** (so it includes only your GitHub connection and optional SSH key).
2. Allow GitHub in your runner egress policy:
   ```sh
   cw --cloud policy allow claude-runner github.com,api.github.com
   ```
3. Replace `--no-profile` in `hooks/spawn-runner` with `--profile YOUR_PROFILE`, and pass `--use-anthropic-gh false` to `claude self-hosted-runner` if you want `gh` to use Codewire's brokered GitHub credential instead of Anthropic's built-in proxy.

## Limits and gotchas

- **Host-side cleanup watcher:** If the orchestrator machine reboots while a runner is running, the `setsid` `cw wait` process is lost. The sandbox stays up until `--ttl 9h` removes it automatically, so you still need no separate reaper.
- **Pre-installed Claude Code under strict egress:** With only `api.anthropic.com` allowed, the workspace image's `/opt/codewire/agents/upgrade/claude` wrapper tries to fetch `https://downloads.claude.ai/claude-code-releases/latest`, fails DNS cleanly, and runs the pre-installed binary (`2.1.332`). Allow `downloads.claude.ai` if you want automatic native updates on startup.
- **Orchestrator stays off-sandbox today:** Running the orchestrator itself inside a sandbox without storing a long-lived `CODEWIRE_API_KEY` or Anthropic environment key inside the VM requires delegated sandbox creation and provider-host binding support that are not yet available.
- **No dedicated `claude-runner` preset or `--rm-on-exit` flag yet:** The explicit `cw create` flags and `setsid` watcher in `hooks/spawn-runner` cover both today.

## Related

- [Agents & skills](@/agents/_index.md)
- [Egress policies](@/secrets/egress.md)
- [Credentials](@/secrets/credentials.md)
- [API keys](@/organizations/api-keys.md)
- [Environments CLI reference](@/reference/cli/environments.md)
