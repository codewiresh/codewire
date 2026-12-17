---
title: Images & presets
description: The default Codewire workspace image (Ubuntu 24.04 + systemd + toolchains + Docker + agents), warm snapshots, and org-shared presets for cloud sandboxes.
updated: 2026-12-17
weight: 3
aliases: ["/guides/presets", "/environments/workspace-image"]
---

Every environment starts from the default Codewire **workspace image** (`--image workspace`) unless you pick another OCI image or an org-shared **preset**.

## The workspace image

You work as `codewire` (UID 1000) in `/workspace` with `systemd` as PID 1 and passwordless `sudo` (on custom non-systemd local VMs, `--no-docker` disables `sudo`):

| Category | Preinstalled |
| --- | --- |
| **System** | Ubuntu 24.04 LTS, `systemd` (PID 1 + `systemctl --user`), `build-essential`, `curl`, `jq`, `tmux`, `vim`, `rsync`, `strace`, `gdb`, `psql` |
| **Languages** | Node.js 22 (`npm`, `pnpm`, `yarn`, `bun`), Python 3.12 (`uv`, `poetry`, `pipx`), Go 1.27, Rust (`cargo`, `rustfmt`, `clippy`) |
| **Containers & Git** | Docker Engine + Buildx + Compose ([Docker inside](@/environments/docker.md)), `git`, GitHub CLI (`gh`), Forgejo CLI (`fj`) |
| **Coding agents** | Claude Code (`claude`), Codex (`codex`), Gemini CLI (`gemini`), Amp (`amp`), Aider (`aider`) |

Add extra tools per environment (`sudo apt-get install`), per repo (`install_command` in [`codewire.yaml`](@/environments/codewire-yaml.md)), or across your org (a preset below).

## Warm builds with snapshots

New environments start with empty compiler caches. Build once, snapshot the disk, and boot future cloud sandboxes already warm:

```sh
cw stop app
cw --cloud snapshot create app --name app-built
cw --cloud create --snapshot app-built
```

Snapshots keep `/workspace` and `/home/codewire` (including Cargo, npm, and Go caches). Remove personal tokens or `.env` files before snapshotting; Codewire-delivered sign-ins are cleared automatically ([Snapshots](@/reference/cli/environments.md#cloud-snapshots)).

## Org-shared presets (cloud)

A **preset** saves an image, install/startup commands, default CPU/RAM/disk, and TTL once for your whole organization, like a server-side `codewire.yaml` shown in `cw create --preset` and the dashboard's **Create Sandbox** form:

```sh
cw preset create team-web --name 'Team web' --image workspace \
  --install 'sudo apt-get update && sudo apt-get install -y redis-tools' \
  --memory 16384 --ttl 4h --description 'Workspace image with redis-cli, 16 GiB'

cw create --name ana-web --preset team-web --repo https://github.com/octocat/Hello-World
```

```sh
cw preset list                     # list org presets
cw preset info team-web            # inspect pinned image digest and defaults
cw preset rm PRESET_ID             # delete by ID (refused while sandboxes use it)
```

Custom images pin to their digest on creation (`workspace` always tracks the current release). Use `--save-preset NAME` on `cw create` to save flags as a preset, or `--write-preset` to write `./codewire.yaml`.

{% details(title="Claude Code image defaults & Amp orb preset recipe") %}
- **Claude Code defaults:** `CLAUDE_CODE_NO_FLICKER=1` enables fullscreen TUI (`unset CLAUDE_CODE_NO_FLICKER` restores inline). `/workspace` and Git repos up to 3 levels deep are auto-trusted in `~/.claude.json` on start.
- **Amp self-hosted orbs:** use a `--startup` script to create UID/GID 1100 `user` with `/home/user` symlinked into `/workspace/.amp-orb/home`, `NOPASSWD:ALL` in `/etc/sudoers.d/90-amp-orb`, and `/usr/local/bin/amp -> /opt/codewire/agents/npm/bin/amp`. Pass `ORB_TOKEN` per run, never in the preset or disk. See [Self-hosted Amp Orbs on Codewire](@/agents/amp.md#self-hosted-amp-orbs-on-codewire) for the full preset and dispatch walkthrough.
{% end %}
