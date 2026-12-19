---
title: T3 Code
description: Connect T3 Code Desktop to any Codewire cloud sandbox or local VM over SSH, or run a persistent T3 Code server inside an environment for mobile and T3 Connect access.
updated: 2026-12-19
weight: 4
---

[T3 Code](https://t3.codes) is an open-source desktop, web, and mobile UI for coding agents such as Claude Code and Codex. Its server runs inside the environment that owns your code, which pairs directly with Codewire's isolated cloud sandboxes, local VMs, and [credential proxy](@/secrets/credentials.md).

Because Codewire's default workspace image already includes Claude Code, Codex, Node.js, `build-essential`, and `systemd`—and keeps your provider credentials outside the VM—you can connect T3 Code either over **SSH** or by running **`t3` as a background service** inside the environment.

## Connect over SSH (Desktop)

1. Create a running environment with your [credential profile](@/secrets/credentials.md) and ensure your managed SSH config is current:

```sh
cw create --cloud --name my-app --profile work
cw t3 my-app
```

`cw t3` updates `~/.ssh/config` (via `cw setup ssh`), verifies the environment is running, and prints its SSH host alias (`cw-cloud-<id>` or `cw-local-<id>`). Use `cw t3 my-app --print-host` in scripts.

2. In **T3 Code Desktop**, open **Settings → Environments → Add environment → SSH** and enter the printed alias (for example `cw-cloud-my-app` or `cw-local-my-vm`).

T3 Code connects over OpenSSH, installs its self-contained runtime under `~/.t3/runtime`, starts its server, and manages loopback port forwarding automatically. Agents spawned by T3 Code inherit Codewire's `PATH` and credential proxy so API keys and provider tokens never enter the VM.

## Run a persistent T3 Code server in the environment (Mobile & T3 Connect)

To keep T3 Code running with your laptop closed—or control your sandbox from the T3 Code mobile app and `app.t3.codes`—install `t3` as a `systemd` user service inside the environment:

```sh
ssh cw-cloud-my-app 'sh -lc "curl -fsSL https://t3.codes/install.sh | sh && t3 service install"'
```

Cloud sandboxes and default local VMs run `systemd`, so `t3code.service` starts automatically and survives SSH disconnects.

### Pair with T3 Connect

Link the sandbox to your T3 account without signing in inside the VM:

```sh
ssh cw-cloud-my-app 'sh -lc "t3 connect --for you@example.com"'
```

Approve the printed pairing code from your signed-in T3 Code desktop or mobile app under your account menu → **T3 Connect**.

### Or open the web UI via a Codewire Preview URL

If you want browser access without T3 Connect, publish port `3773`:

```sh
cw ports my-app --publish 3773 --label t3 --access creator
```

Or declare it in `codewire.yaml` so every new environment publishes it automatically:

```yaml
# codewire.yaml
version: 1
ports:
  - port: 3773
    label: t3
    access: creator
```

{% details(title="Troubleshooting and shared-NAT rate limits") %}
- **GitHub rate limit during `install.sh` (HTTP 403 on `/releases/latest`):** on shared cloud egress IPs, pin the release version explicitly so the installer skips the `/releases/latest` lookup:
  ```sh
  curl -fsSL https://t3.codes/install.sh | T3CODE_VERSION=0.1.17 sh
  ```
  T3 Code Desktop's SSH bootstrap passes its exact version automatically and is not affected.
- **Verify agent CLIs over non-interactive SSH:**
  ```sh
  ssh cw-cloud-my-app 'sh -lc "command -v claude codex"'
  ```
- **Check service health:** `ssh cw-cloud-my-app 'sh -lc "t3 status --json"'`.
{% end %}
