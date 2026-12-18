---
title: SSH, VS Code & files
description: Connect to any cloud sandbox or local VM with OpenSSH, scp, rsync, cw cp, port forwarding, or VS Code Remote-SSH.
updated: 2026-12-18
weight: 2
aliases: ["/guides/ssh-and-vscode", "/access/files"]
---

Every environment runs an SSH/SFTP/SCP server inside its daemon. Run `cw setup ssh` once (already run by `cw setup`), then use SSH, VS Code, or file transfer tools:

```sh
cw setup ssh                                    # adds managed block to ~/.ssh/config
ssh cw-cloud-my-app                             # cloud sandbox
ssh cw-local-my-vm                              # local VM
cw vscode my-app --folder /workspace/my-repo    # open in VS Code Remote-SSH
cw cp notes.txt my-app:/workspace/notes.txt     # upload a file (or download)
```

## OpenSSH

Use `cw-cloud-<name-or-id>` for cloud sandboxes and `cw-local-<name-or-id>` for local VMs (no bare `cw-NAME` alias, so local and cloud names never collide):

```sh
ssh cw-cloud-my-app
scp ./fixture.json cw-cloud-my-app:/workspace/
rsync -av cw-cloud-my-app:/workspace/out/ ./out/
sftp cw-cloud-my-app
ssh cw-local-my-vm 'make test'
```

Host keys are verified automatically via `KnownHostsCommand` (no TOFU prompt). Remove the managed block with `cw setup ssh remove`.

## Copy files (`cw cp`)

```sh
cw cp notes.txt my-app:/workspace/notes.txt          # upload a file
cw cp my-app:/workspace/result.txt ./result.txt      # download a file
cw cp -r ./src my-app:/workspace/src                 # upload a directory tree
cw cp -r my-app:/workspace/out ./out                 # download a directory tree
```

Works on both cloud sandboxes and local VMs (on local VMs, the VM path must be under `/workspace`). Pass `-r` (or `--recursive`) to copy directories; without `-r`, directories are refused. Large cloud uploads (> 64 MiB) upload in parts and resume automatically if interrupted, including inside recursive directory copies.

## Port forwarding

Forward ports or Unix sockets from an environment's loopback to your machine:

```sh
ssh -N -L 8080:localhost:3000 cw-cloud-my-app   # http://localhost:8080 locally
ssh -W localhost:5432 cw-cloud-my-app           # stdio for ProxyCommand chains
ssh -N -D 1080 cw-cloud-my-app                  # SOCKS proxy (used by VS Code)
```

Forwards reach the environment's loopback only (external hosts, metadata addresses, and Codewire's internal credential bridge / daemon ports are refused). Reverse (`-R`), agent, and X11 forwarding are disabled.

### Unix sockets

Forward a Unix socket by absolute path (≤ 107 bytes; runs as the environment's user, e.g. `/run/docker/docker.sock`):

```sh
ssh -N -L "$PWD/app.sock:/home/codewire/app.sock" cw-cloud-my-app
ssh -W /home/codewire/app.sock cw-cloud-my-app
```

## VS Code & disconnects

```sh
cw vscode my-app                          # cloud sandbox (or Open in VS Code in dashboard)
cw --local vscode my-vm                   # local VM
```

Plain `ssh` sessions end after ~1 minute offline along with their child processes. Editors reconnect automatically; for long-running shells or jobs, use `cw shell --durable my-app` or `cw run --detach` ([Terminal sessions](@/access/sessions.md)).

{% details(title="SSH config safety, CVE-2023-51385, and transport fallback") %}
- **Config edits:** `cw setup ssh` writes atomically, preserves symlinks/permissions, and supports `--dry-run`. `cw doctor` checks the block.
- **OpenSSH version:** use OpenSSH 9.6+ (or a build patched for CVE-2023-51385) since the block passes `%n` to `ProxyCommand`.
- **Transport:** for cloud sandboxes, `cw` tries direct UDP → UDP relay → DERP over TCP → WebSocket SSH proxy. Check with `cw doctor tailnet my-app`.
- **Trusted hosts:** use `cw shell ENV` instead of SSH aliases.
{% end %}
