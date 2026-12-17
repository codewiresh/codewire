---
title: Amp
description: Host Sourcegraph Amp self-hosted orbs on Codewire cloud sandboxes, or run the Amp CLI directly in a local VM or cloud sandbox.
updated: 2026-12-17
weight: 4
---

There are two ways to run **Amp** (`@sourcegraph/amp`) on Codewire:

1. **[Self-hosted Amp Orbs on Codewire](#self-hosted-amp-orbs-on-codewire):** run `amp orb provider` on a host you control and dispatch each Amp cloud thread to its own Codewire cloud sandbox.
2. **[Run Amp CLI directly in a Codewire sandbox](#run-amp-cli-directly-in-a-codewire-sandbox):** use the `amp` binary pre-installed in Codewire's default `workspace` image inside a durable terminal session in a local VM or cloud sandbox.

## Self-hosted Amp Orbs on Codewire {#self-hosted-amp-orbs-on-codewire}

Amp's self-hosted orbs execute Amp cloud threads on your own compute. One long-running `amp orb provider` process connects **outbound only over HTTPS** to Amp (`ampcode.com`)—no inbound ports, webhooks, or public listeners are required. When Amp schedules work, the provider invokes your dispatch script with `ORB_OPERATION` (`spawn`, `pause`, or `delete`), `ORB_ID`, `ORB_SNAPSHOT_ID`, and a short-lived, thread-scoped `ORB_TOKEN`.

With Codewire, each orb maps to one cloud sandbox created from an `amp-orb` preset with a restricted egress policy. Every sandbox connects outbound to Amp over HTTPS and keeps its disk across `pause` and `spawn`.

{% aside(kind="note") %}
Run `amp orb provider` and the dispatch script on a machine you control, not inside a sandbox. That host holds your two long-lived credentials: `AMP_ORB_PROVIDER_TOKEN` and `CODEWIRE_API_KEY`. Neither enters any orb sandbox; each orb receives only its short-lived `ORB_TOKEN` via `cw run --env` and runs with `--no-profile`.
{% end %}

### Before you start

- `cw` signed in on the provider host with `CODEWIRE_API_KEY` ([API keys](@/organizations/api-keys.md)).
- `jq` and `amp` (with `amp orb provider`) installed on the provider host.
- An `AMP_ORB_PROVIDER_TOKEN` from Amp's self-hosted orb settings (run only one `amp orb provider` process per token).
- Organization owner or admin role (once) to create the `amp-orb` preset and egress policy.

### 1. Create the `amp-orb` preset

Amp's orb image contract requires glibc, `git` 2.34+, `/usr/local/bin/amp`, and a `user` account with `/home/user` and passwordless `sudo`. Codewire's default `workspace` image already ships glibc, `git`, and `amp`, so a preset `--startup` script provisions the `user` account, persistent home, sudoers rule, and `/usr/local/bin/amp` link on every boot:

```sh
cat > amp-orb-startup.sh <<'SCRIPT'
set -eu
kept=/workspace/.amp-orb
for path in "$kept" "$kept/home"; do
  if [ -L "$path" ]; then echo "amp-orb: $path is a link; refusing" >&2; exit 1; fi
done
sudo mkdir -p "$kept/home"
for path in "$kept" "$kept/home"; do
  if [ -L "$path" ]; then echo "amp-orb: $path is a link; refusing" >&2; exit 1; fi
done
getent group user >/dev/null || sudo groupadd --gid 1100 user
id -u user >/dev/null 2>&1 || sudo useradd --uid 1100 --gid 1100 \
  --no-create-home --home-dir /home/user --shell /bin/bash user
sudo chown -h user:user "$kept/home"
sudo find "$kept/home" -maxdepth 0 -type d -exec chmod 0700 {} +
sudo ln -sfn "$kept/home" /home/user
staged=$(sudo mktemp /etc/sudoers.d/.amp-orb.XXXXXX)
printf 'user ALL=(ALL) NOPASSWD:ALL\n' | sudo tee "$staged" >/dev/null
sudo chown root:root "$staged"
sudo chmod 0440 "$staged"
sudo visudo -cf "$staged" >/dev/null || { sudo rm -f "$staged"; exit 1; }
sudo mv -f "$staged" /etc/sudoers.d/90-amp-orb
sudo ln -sfn /opt/codewire/agents/npm/bin/amp /usr/local/bin/amp
SCRIPT

cw preset create amp-orb --name 'Amp orb' --image workspace \
  --startup "$(cat amp-orb-startup.sh)" \
  --description "Meets Amp's self-hosted orb image contract"
```

Why the startup script is structured this way:

- **Runs on every start (`--startup`, not `--install`):** `cw stop` and `cw start` keep `/workspace` and `/home/codewire`, while recreating the image rootfs. Running the idempotent script on startup restores `user`, `/etc/sudoers.d/90-amp-orb`, and `/usr/local/bin/amp` after every pause/resume.
- **Persistent `/home/user` with fixed UID/GID 1100:** symlinking `/home/user` to `/workspace/.amp-orb/home` keeps orb state across `cw stop`/`cw start` and includes it in snapshots.
- **Safe against workspace symlinks:** the script refuses symlinks under `/workspace/.amp-orb` before changing ownership or permissions, and validates the staged sudoers file with `visudo -cf` before moving it into place.
- **No `ORB_TOKEN` in the preset or on disk:** Amp's thread-scoped token is passed only at bootstrap time via `cw run --env`.

### 2. Create a restricted cloud egress policy

Allow outbound HTTPS to Amp's orb endpoints while blocking everything else. Codewire always blocks `169.254.169.254`, private, loopback, and link-local addresses under every [egress policy](@/secrets/egress.md):

```sh
cw --cloud policy create amp-orb --allow ampcode.com,tunnel.ampcode.com,static.ampcode.com
```

Add your Git forge or package registries (for example `cw --cloud policy allow amp-orb github.com,api.github.com`) if your orb threads clone repositories or install packages directly.

### 3. Write the orb dispatch script

Amp calls your dispatch script once per job with no arguments and expects every operation to be idempotent and complete within five minutes:

| `ORB_OPERATION` | Codewire action |
| --- | --- |
| `spawn` (new) | `cw create --cloud --name "$ORB_ID" --preset amp-orb` (or `--snapshot "$ORB_SNAPSHOT_ID"` when set) |
| `spawn` (paused) | `cw start "$ORB_ID"` (boots the kept disk and re-runs the startup script) |
| `spawn` (bootstrap) | `cw run --in "$ORB_ID" --name orb-bootstrap --detach --no-tty --env ORB_TOKEN="$ORB_TOKEN" -- sudo -u user -E amp orb bootstrap` |
| `pause` | `cw stop "$ORB_ID"` (plus `cw --cloud snapshot create "$ORB_ID" --name "$ORB_SNAPSHOT_ID"` when `ORB_SNAPSHOT_ID` is set) |
| `delete` | `cw rm --cloud --yes "$ORB_ID"` |

Save this executable script as `amp-orb-dispatch.sh` (`chmod +x amp-orb-dispatch.sh`):

```sh
#!/usr/bin/env bash
# Called by `amp orb provider` once per spawn, pause, or delete job.
set -euo pipefail

POLICY="${AMP_ORB_POLICY:-amp-orb}"
PRESET="${AMP_ORB_PRESET:-amp-orb}"
ORB_ID="${ORB_ID:?}"

case "${ORB_OPERATION:?}" in
  spawn)
    state="$(cw ls --cloud --output json | jq -r --arg n "$ORB_ID" '.[] | select(.name == $n) | .state')"
    case "$state" in
      ""|failed)
        if [ -n "${ORB_SNAPSHOT_ID:-}" ]; then
          cw create --cloud --name "$ORB_ID" --snapshot "$ORB_SNAPSHOT_ID" \
            --no-file --no-profile --policy "$POLICY" --yes >/dev/null
        else
          cw create --cloud --name "$ORB_ID" --preset "$PRESET" \
            --no-file --no-profile --policy "$POLICY" --yes >/dev/null
        fi
        ;;
      stopped|hibernated|pending|errored)
        cw start "$ORB_ID" >/dev/null
        ;;
      running|starting|creating)
        ;;
    esac

    env_args=(--env "ORB_TOKEN=${ORB_TOKEN:?}")
    if [ -n "${AMP_URL:-}" ]; then
      env_args+=(--env "AMP_URL=${AMP_URL}")
    fi
    cw run --in "$ORB_ID" --name orb-bootstrap --detach --no-tty "${env_args[@]}" -- \
      sudo -u user -E amp orb bootstrap >/dev/null
    ;;

  pause)
    state="$(cw ls --cloud --output json | jq -r --arg n "$ORB_ID" '.[] | select(.name == $n) | .state')"
    case "$state" in
      running|starting|creating)
        cw stop "$ORB_ID" >/dev/null
        ;;
    esac
    if [ -n "${ORB_SNAPSHOT_ID:-}" ]; then
      cw --cloud snapshot create "$ORB_ID" --name "$ORB_SNAPSHOT_ID" >/dev/null
    fi
    ;;

  delete)
    cw rm --cloud --yes "$ORB_ID" >/dev/null 2>&1 || true
    ;;

  *)
    echo "unsupported ORB_OPERATION: $ORB_OPERATION" >&2
    exit 1
    ;;
esac
```

`cw stop` preserves the sandbox disk natively, `cw --cloud snapshot create` implements `ORB_SNAPSHOT_ID` directly, and warm pools keep cold `spawn` calls well inside Amp's five-minute timeout.

### 4. Start `amp orb provider`

Export your credentials on the provider host and start the provider:

```sh
export CODEWIRE_API_KEY="cw_..."
export AMP_ORB_PROVIDER_TOKEN="..."
amp orb provider ./amp-orb-dispatch.sh
```

Inspect active orbs, bootstrap logs, or blocked egress at any time:

```sh
cw ls --cloud
cw logs ORB_ID --session orb-bootstrap --follow
cw --cloud policy log ORB_ID
```

## Run Amp CLI directly in a Codewire sandbox {#run-amp-cli-directly-in-a-codewire-sandbox}

If you want to drive the Amp CLI yourself rather than hosting Amp Orbs, `amp` is pre-installed in Codewire's default `workspace` image. It runs as a durable terminal session in both local VMs and cloud sandboxes (managed conversations via `--agent amp` are not supported today).

### 1. Create an environment and start Amp

```sh
cw create --local --name amp-demo --path .     # or: cw create --name amp-demo
cw run --in amp-demo --name amp --tty --detach -- amp
cw attach amp-demo --session amp               # Ctrl-B, then d detaches
```

Inspect or stop the session later without touching the environment:

```sh
cw ls amp-demo
cw logs amp-demo --session amp
cw stop amp-demo --session amp
```

### 2. Authenticate Amp

- **Built-in `amp` credential (recommended):** store `AMP_API_KEY` in Codewire's [credential proxy](@/secrets/credential-proxy.md) so the real key never enters the VM—Codewire projects a `cwp1_` placeholder in `AMP_API_KEY` and swaps it at the TLS front door on `ampcode.com` (use `--local` instead of `--cloud` for local VMs):
  ```sh
  printf '%s' "$AMP_API_KEY" | cw credentials --cloud add amp --name work
  cw credentials --cloud --profile work set amp work
  cw create --name amp-demo --profile work
  ```
- **Device-code sign-in:** run `amp` (or `amp login`) without `AMP_API_KEY`, open the printed `https://ampcode.com/auth/cli/device?...` URL, and confirm the code. The login lives in the environment's persistent home and survives `cw stop` and `cw start`.
- **Per-run environment variable or application secret:** forward `AMP_API_KEY` for one run (`cw run --in amp-demo --no-tty --env AMP_API_KEY -- sh -lc 'amp -x "..." </dev/null'`) or attach a personal/project [application secret](@/secrets/application-secrets.md). Unlike the built-in `amp` credential, plain application secrets and `--env` values are readable by workload processes inside the VM.

### 3. Run unattended (YOLO mode) and one-shot tasks

Codewire does not pre-configure bypass mode for Amp automatically. Inside an isolated VM, opt in per run with `--dangerously-allow-all` or persist it in `~/.config/amp/settings.json`:

```sh
# One-shot non-interactive task
cw run --in amp-demo --no-tty -- sh -lc \
  'amp --dangerously-allow-all -x "Run the test suite and fix any failures." </dev/null'

# Persist bypass mode in this environment's home
cw run --in amp-demo --no-tty -- sh -lc \
  'mkdir -p ~/.config/amp && printf "{\"amp.dangerouslyAllowAll\": true}\n" > ~/.config/amp/settings.json'
```

{% aside(kind="caution") %}
Use `--dangerously-allow-all` and `amp.dangerouslyAllowAll` only inside an isolated local VM or cloud sandbox, never on an unisolated trusted host.
{% end %}

### 4. Update Amp and clean up

`amp update` installs the latest `@sourcegraph/amp` into `/home/codewire/.npm-global/bin/amp`, which precedes the image wrapper on `PATH` and persists across `cw stop` and `cw start`:

```sh
cw run --in amp-demo --no-tty -- amp update   # or: --target-version VERSION
cw stop amp-demo                               # keeps workspace and saved login
cw rm --yes amp-demo                           # removes environment and disk
```

## Gotchas

- **Close stdin for non-interactive `amp -x`:** `amp -x` waits on stdin if the stream stays open. In `cw run --no-tty`, wrap the command with `</dev/null` (`sh -lc 'amp -x "..." </dev/null'`); otherwise Amp exits with `Error: Timeout while reading from stdin`.
- **Use `--startup`, not `--install`, for `amp-orb`:** `cw stop` and `cw start` replace the image rootfs while keeping `/workspace`, so `user`, `/etc/sudoers.d/90-amp-orb`, and `/usr/local/bin/amp` must be recreated on every boot.
- **Custom images without Amp:** install with `npm install --global --allow-scripts=@ampcode/cli @sourcegraph/amp` so `@ampcode/cli`'s postinstall script fetches the native binary (without it, `amp` fails with `Amp native binary not installed`).
- **Wrapper `amp update` flags:** `amp update` (and `amp up`) accepts only `--target-version VERSION`; other options exit with code `2`.

## Related

- [Agents & skills](@/agents/_index.md)
- [Images & presets](@/environments/presets.md)
- [Credential proxy](@/secrets/credential-proxy.md)
- [Egress policies](@/secrets/egress.md)
- [API keys](@/organizations/api-keys.md)
- [Terminal sessions](@/access/sessions.md)
- [Application secrets](@/secrets/application-secrets.md)
