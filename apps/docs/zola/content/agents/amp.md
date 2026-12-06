---
title: Amp
description: Run Sourcegraph Amp as a durable terminal session in a Codewire local VM or cloud sandbox, sign in with device code or AMP_API_KEY, and update it cleanly.
updated: 2026-12-06
weight: 4
---

**Amp** (`@sourcegraph/amp`) is pre-installed in Codewire's default `workspace` image. It runs as a durable terminal session in both local VMs and cloud sandboxes—not as a managed conversation (`--agent amp` is not supported today).

## 1. Create an environment and verify Amp

Create a local VM (no account required) or a cloud sandbox from your project directory, then check the pre-installed `amp` binary:

```sh
cw create --local --name amp-demo --path .     # or: cw create --name amp-demo
cw run --in amp-demo --no-tty -- sh -lc 'command -v amp; amp --version'
```

On a fresh `workspace` image, `amp` resolves to Codewire's read-only image wrapper and prints the pinned version:

```text
/opt/codewire/agents/upgrade/amp
0.0.1794830433-g119204 (released 2026-11-16T12:00:33.000Z, 19d ago)
```

If you use a custom image without Amp, install it into the environment's home with `@ampcode/cli`'s postinstall script enabled:

```sh
cw run --in amp-demo --no-tty -- npm install --global --allow-scripts=@ampcode/cli @sourcegraph/amp
```

## 2. Start Amp as a terminal session

Start Amp in a named durable terminal session and attach to its UI:

```sh
cw run --in amp-demo --name amp --tty --detach -- amp
cw attach amp-demo --session amp               # Ctrl-B, then d detaches
```

Inspect or stop the session later without touching the environment:

```sh
cw ls amp-demo
cw logs amp-demo --session amp
cw stop amp-demo --session amp
```

**Managed conversations are not supported for Amp today.** Running `cw run --in amp-demo --agent amp` is refused (`invalid value 'amp' for '--agent <AGENT>'`); Codewire does not queue messages via `cw msg`, collect replies in `cw inbox`, or steer Amp turns.

## 3. Run unattended (YOLO mode)

Because each Codewire environment is an isolated VM, you can let Amp execute shell commands and edits without stopping on confirmation prompts. Unlike Claude Code, Codex, and Antigravity, Codewire does not pre-configure bypass mode for Amp automatically—opt in with `--dangerously-allow-all` per run or `amp.dangerouslyAllowAll` in the environment's Amp settings.

**Per session (`--dangerously-allow-all`):**

```sh
# Interactive durable terminal session without command confirmation prompts
cw run --in amp-demo --name amp --tty --detach -- amp --dangerously-allow-all
cw attach amp-demo --session amp

# Non-interactive one-shot task
cw run --in amp-demo --no-tty -- sh -lc \
  'amp --dangerously-allow-all -x "Run the test suite and fix any failures." </dev/null'
```

**Persistent default inside this environment (`~/.config/amp/settings.json`):**

Write `"amp.dangerouslyAllowAll": true` once so every `amp` invocation in this VM skips command confirmations (it lives in the persistent home and survives `cw stop` and `cw start`):

```sh
cw run --in amp-demo --no-tty -- sh -lc \
  'mkdir -p ~/.config/amp && printf "{\"amp.dangerouslyAllowAll\": true}\n" > ~/.config/amp/settings.json'
```

{% aside(kind="caution") %}
Use `--dangerously-allow-all` and `amp.dangerouslyAllowAll` only inside an isolated local VM or cloud sandbox, never on an unisolated trusted host.
{% end %}

## 4. Sign in or supply `AMP_API_KEY`

**Codewire has no built-in Amp credential profile slot today.** `cw credentials` brokers Codex, Claude, Antigravity, OpenAI, Anthropic, Gemini, GitHub, and SSH—not Amp. Authenticate Amp in one of three ways:

### Option A: Device-code sign-in inside the environment

Start `amp` (or `amp login`) with no `AMP_API_KEY` set. Amp prints a device-code link:

```text
No API key found. Starting login flow...
To log in, visit:

https://ampcode.com/auth/cli/device?user_code=ABCD-EFGH

and confirm that the code shown matches: ABCD-EFGH

Waiting for confirmation in the browser...
```

Open the URL on any device and confirm the code. Amp stores its login in the environment's persistent home, so it survives `cw stop` and `cw start` and is removed when you delete the environment.

### Option B: Pass `AMP_API_KEY` for one run (`cw run --env`)

Forward `AMP_API_KEY` from your local shell into a single session without storing it in the environment's config or disk:

```sh
cw run --in amp-demo --no-tty --env AMP_API_KEY -- sh -lc 'amp -x "Summarize this repository." </dev/null'
```

### Option C: Store `AMP_API_KEY` as an application secret

For repeat runs across sessions or sandboxes, store `AMP_API_KEY` in a personal or project [application secret](@/secrets/application-secrets.md) and select it on the environment:

```sh
printf '%s\n' "$AMP_API_KEY" | cw secrets --cloud --user set AMP_API_KEY
cw create --name amp-demo --user-secrets platform
```

{% aside(kind="note") %}
Plain application secrets and `cw run --env` values are readable by workload processes inside the VM, unlike built-in provider [credentials](@/secrets/credentials.md) handled by the credential proxy.
{% end %}

## 5. Run a task end to end

Once signed in via device code (or with `AMP_API_KEY` supplied via `--env` or an application secret), run a non-interactive task with `amp -x` (adding `--dangerously-allow-all` to run unattended) or work interactively in the attached `amp` session:

```sh
cw run --in amp-demo --no-tty -- sh -lc 'amp --dangerously-allow-all -x "Inspect git status and summarize what is in /workspace." </dev/null'
```

When authenticated, `amp -x` runs the prompt in execute mode and prints the final assistant message. Without a valid key, it either starts the device-code flow (no key) or exits `1` with `Error: Invalid or missing API key. Run 'amp login' to authenticate.`

When finished, stop or remove the environment:

```sh
cw stop amp-demo                               # keeps workspace and saved login
cw rm --yes amp-demo                           # removes environment and disk
```

## 6. Update Amp

On a fresh environment, `amp update` installs the latest `@sourcegraph/amp` into `/home/codewire/.npm-global/bin/amp`, which comes ahead of the image wrapper on `PATH` and persists across `cw stop` and `cw start`:

```sh
cw run --in amp-demo --no-tty -- amp update
cw run --in amp-demo --no-tty -- sh -lc 'command -v amp; amp --version'
```

```text
/home/codewire/.npm-global/bin/amp
0.0.1796544052-gbc7ca7 (released 2026-12-06T08:00:52.000Z, 2h ago)
```

To pin a specific release on the first update, pass `--target-version VERSION`.

## Gotchas

- **Close stdin for non-interactive `amp -x`:** `amp -x` waits on stdin if the stream stays open. In `cw run --no-tty`, wrap the command with `</dev/null` (`sh -lc 'amp -x "..." </dev/null'`); otherwise Amp exits with `Error: Timeout while reading from stdin`.
- **Manual `npm install` needs `--allow-scripts=@ampcode/cli`:** plain `npm install --global @sourcegraph/amp` skips `@ampcode/cli`'s postinstall script and leaves a stub that prints `Amp native binary not installed`.
- **Image wrapper `amp update` flags:** before the first update, `/opt/codewire/agents/upgrade/amp` accepts only `--target-version VERSION`; passing any other option (such as `--porcelain`) exits with code `2`.
- **A second `amp update` currently fails:** once `/home/codewire/.npm-global/bin/amp` takes precedence on `PATH`, later `amp update` calls run Amp's own updater, which currently fails inside a Codewire environment with `Error: could not check for updates: npm view @sourcegraph/amp@latest failed: exited with code 0` even though `npm view @sourcegraph/amp@latest version` succeeds. To update again, pass the version explicitly or call the image wrapper directly:
  ```sh
  cw run --in amp-demo --no-tty -- sh -lc 'amp update --target-version "$(npm view @sourcegraph/amp@latest version)"'
  # or:
  cw run --in amp-demo --no-tty -- /opt/codewire/agents/upgrade/amp update
  ```
- **Amp self-hosted orbs:** if you want Amp's own servers to launch Codewire sandboxes as self-hosted orbs instead of running Amp inside a sandbox yourself, see the Amp orb preset recipe in [Presets](@/environments/presets.md).

## Related

- [Agents & skills](@/agents/_index.md)
- [Terminal sessions](@/access/sessions.md)
- [Application secrets](@/secrets/application-secrets.md)
- [Presets](@/environments/presets.md)
