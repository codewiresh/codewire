---
title: Preview environments
description: Spin up a cloud sandbox per branch or pull request with an HTTPS preview URL and automatic TTL cleanup.
updated: 2026-12-05
weight: 2
aliases: ["/use-cases/preview-per-pull-request"]
---

Give every pull request its own live HTTPS URL so reviewers can click instead of checking out a branch, with automatic deletion when its TTL expires.

{% aside(kind="note") %}
**Pieces used:** **Environment** (`pr-42`, cloud sandbox with `--ttl 2h`) · **Image** (`workspace`) · **Workspace** (`--repo URL@branch` cloned into `/workspace`) · **Preset / `codewire.yaml`** (optional, for repeatable ports/install) · **Credentials** (GitHub App for private repos).
{% end %}

```sh
# 1. Create a cloud sandbox from the PR branch with a 2-hour lifetime
cw create --cloud --name pr-42 --image workspace \
  --repo https://github.com/octocat/Hello-World@master --ttl 2h

# 2. Start the app in a durable background session
cw run --in pr-42 --name web --detach -- python3 -m http.server 3000 --directory /workspace/Hello-World

# 3. Publish an HTTPS preview URL for your org
cw ports pr-42 --publish 3000 --label web --access org_members
```

## Notes

- **Access levels:** `creator` (default, only you), `org_members` (teammates sign in), or `public` (anyone with the link). See [Ports and preview URLs](@/access/ports.md).
- **Private repos:** connect the [Codewire GitHub App](@/access/git.md) once and attach a `--profile`.
- **Lifetime & cleanup:** `--ttl 2h` auto-deletes the sandbox when time is up (`cw extend pr-42 --hours 4` extends it; `cw rm pr-42` removes it immediately when the PR closes).
- **In CI:** set `CODEWIRE_API_KEY` ([API keys](@/organizations/api-keys.md)), name the sandbox after the PR number, and comment the printed `URL:` on the PR. Declare `repositories`, `install_command`, and `ports` in [`codewire.yaml`](@/environments/codewire-yaml.md) to avoid repeating flags.
