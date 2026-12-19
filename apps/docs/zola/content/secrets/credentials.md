---
title: Credentials
description: Connect Codex, Claude, OpenAI, Anthropic, GitHub, and SSH keys outside your VM, then bundle them into a profile.
updated: 2026-12-19
weight: 1
aliases: ["/guides/credentials"]
---

A **credential** is one provider key or sign-in stored outside your VM. A **profile** bundles credentials (one per provider slot) so you can attach them to any environment with `--profile`.

```sh
# 1. Store credentials (choose --cloud or --local)
cw credentials --cloud connect codex --name work-codex
cw credentials --cloud connect claude --name work-claude
cw credentials --cloud generate ssh --name work-ssh

# 2. Bundle into a profile
cw credentials --cloud --profile work set codex work-codex
cw credentials --cloud --profile work set anthropic work-claude
cw credentials --cloud --profile work set ssh work-ssh

# 3. Attach to an environment
cw create --cloud --name app --profile work
cw create --local --name app --path . --profile work
```

Every `cw credentials` command names its store before the subcommand: `--cloud` (in your Codewire account; works with cloud sandboxes and local VMs) or `--local` (on this computer, using Linux Secret Service or macOS Keychain; local VMs only). API keys and tokens are read from a hidden prompt or stdin, never CLI arguments.

## Add or connect providers

| Provider | Command (`--cloud` or `--local`) | Notes |
| --- | --- | --- |
| **Codex (ChatGPT sign-in)** | `cw credentials --cloud connect codex --name NAME` | Enable *Device code authorization for Codex* in ChatGPT Security settings first. Personal only. |
| **Claude (sign-in)** | `cw credentials --cloud connect claude --name NAME` | Full Pro/Max/Team/Enterprise plan + `/usage` support. |
| **Claude (setup token)** | `claude setup-token` then `cw credentials --cloud connect claude-token --name NAME` | 1-year token; no `/usage` display. |
| **Antigravity (Google sign-in)** | `cw credentials --cloud connect antigravity --name NAME` | For managed and interactive `agy`. |
| **OpenAI / Anthropic / Gemini / Amp / Kimi / Z.ai API key** | `printf '%s' "$API_KEY" \| cw credentials --cloud add openai\|anthropic\|gemini\|amp\|kimi\|zai --name NAME` | Rotate anytime with `cw credentials --cloud rotate NAME`. |
| **SSH key** | `cw credentials --cloud generate ssh --name NAME` or `add ssh --name NAME --key-file PATH` | Exposed via `SSH_AUTH_SOCK`; private key never enters the VM. |
| **GitHub** | `cw credentials --cloud connect github --name NAME` | Installs the Codewire GitHub App (**Only select repositories**); included in every profile automatically. |

## Build and attach a profile

A profile has one slot per provider: `codex`, `openai`, `anthropic`, `antigravity`, `gemini`, `amp`, `kimi`, `zai`, `ssh`. The first `set` creates the profile; updating a slot creates a new revision (existing environments keep the revision they selected).

```sh
cw credentials --cloud --profile work get
cw credentials --cloud profiles list
cw credentials --cloud profiles default work      # change default cloud profile
```

Attach or change a profile on an environment:

```sh
cw create --profile work                          # uses matching store (--cloud or --local)
cw create --local --profile platform:work         # explicit store qualifier when mixing
cw create --no-profile                            # attach no credentials
cw update app --profile work                      # restarts after confirmation; disk stays
cw update app --clear-profile
```

Your first cloud profile becomes your default for cloud creates unless you pass `--no-profile`. Managed Codex uses `codex` (falling back to `openai`), Claude Code uses `anthropic`, and `agy` uses `antigravity` (or `gemini`).

## Inspect, revoke, and delete

```sh
cw credentials --cloud list                       # metadata only
cw credentials --cloud get work-codex
cw credentials --cloud rename OLD NEW
cw credentials --cloud revoke NAME                # stops use at next request
cw credentials --cloud delete NAME                # revokes first if active
```

{% details(title="Revocation behavior and local Secret Service notes") %}
- **Revoking:** for Codex sign-ins, Antigravity sign-ins, and GitHub App connections, Codewire also asks OpenAI, Google, or GitHub to revoke the token (remove the GitHub App authorization in GitHub settings, or Codewire's access in Google Account permissions, to sever it completely). For API keys, also revoke them in your provider's console.
- **On this computer (`--local`):** requires an unlocked Secret Service on Linux (GNOME Keyring / KWallet) or Keychain on macOS.
- **Your own keys inside a local VM:** requests without Codewire's placeholder bypass the broker and follow the VM's [egress policy](@/secrets/egress.md).
{% end %}
