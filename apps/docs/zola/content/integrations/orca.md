---
title: Orca
description: Run each Orca workspace in its own Codewire local VM or cloud sandbox with the Codewire plugin, or connect Orca over SSH.
updated: 2026-12-14
weight: 11
aliases: ["/access/orca"]
---

{{ tool_logo(name="orca") }}

[Orca](https://orca.dev) runs coding agents in parallel across Git worktrees. Pair it with Codewire either via the **Codewire plugin** (one VM per Orca workspace) or by pointing Orca at any existing environment over SSH.

## Install the Codewire plugin

Requires Orca 1.4.245+, `cw` ([installed](@/install.md)), and `cw setup ssh` (plus `cw login` for cloud sandboxes):

1. Enable **Settings → Experimental → Cloud VM** in Orca.
2. Add `integrations/orca` from a Codewire checkout under **Settings → Plugins → Development folders** (or run `orca plugin dev load integrations/orca`) and approve the plugin commands.
3. Create a workspace in a Git project and pick **Codewire local VM** or **Codewire cloud sandbox** under **Run on**.

| Orca action | Codewire local VM | Codewire cloud sandbox |
| --- | --- | --- |
| Create | `cw --local create --path . --path-mode clone` (committed state only) | `cw --cloud create` (clones `origin`) |
| Sleep / Wake / Delete | `cw --local stop` / `start` / `rm` | `cw --cloud stop` / `start` / `rm` |

## Connect to an existing environment

Verify `ssh cw-cloud-my-app` (or `cw-local-my-vm`) works, then in Orca open **Settings → SSH → Add Target**:
- **Host:** `cw-cloud-my-app` (or `cw-local-my-vm`) · **User:** `codewire` · leave identity file empty → **Test → Save**.

{% details(title="Network and image notes for Orca") %}
- Orca downloads a Node runtime from `nodejs.org` on your machine to upload its relay (allow `nodejs.org` in your firewall) and compiles `node-pty` inside the environment (needs a C++ compiler; included in the default `workspace` image).
- Local VM workspaces receive committed Git state only (no uncommitted files or host mounts); cloud sandboxes clone what is pushed to `origin` using your [Git access](@/access/git.md).
{% end %}
