---
title: Sandboxes
description: Run untrusted code or reproducible project environments in an isolated VM, with a copy, clone, or live mount of your workspace and optional credentials.
updated: 2026-12-18
weight: 3
aliases: ["/use-cases/untrusted-code", "/use-cases/development-sandboxes", "/use-cases/local-first", "/use-cases/team-workspaces"]
---

Run an unfamiliar repo, install script, or full-permission agent in a disposable VM that cannot touch your host files or keys, or share one reproducible setup across a team with `codewire.yaml` or a preset.

{% aside(kind="note") %}
**Pieces used:** **Environment** (`scratch`, local VM or hosted) · **Image** (`workspace` default) · **Workspace** (`--path-mode copy` or `clone` into `/workspace`) · **Profile / Credentials** (none by default) · **Preset** (optional for teams).
{% end %}

```sh
cw create --local --name scratch --path . --path-mode copy   # one-time copy, no credentials
cw run --in scratch --no-tty -- ./untrusted-script.sh        # isolated kernel + Docker
cw rm --local scratch                                        # deletes VM and its copy
```

## Choose how your workspace enters the VM

| Mode | What goes into `/workspace` | Host files safe? |
| --- | --- | --- |
| `--path-mode clone` | Fresh Git clone of committed state only | Yes (safest) |
| `--path-mode copy` | One-time copy of folder (including uncommitted edits) | Yes |
| `--path-mode mount` *(default)* | Live read-write mount of your folder | **No** (guest root can edit or delete host files) |

{% aside(kind="caution") %}
With a live mount (`--path-mode mount`), untrusted code can modify `.git` hooks or config that `git` on your host runs later. Use `clone` or `copy` for untrusted code, and pull commits rather than copying `.git` out with `cw cp -r`.
{% end %}

## Reproducible setups for a project or team

- **Per-repo (`codewire.yaml`):** check a [`codewire.yaml`](@/environments/codewire-yaml.md) into your repo with `image`, `install_command`, `ports`, and `workspace.vm_only` so everyone runs `cw create --local --name app` and gets the same environment.
- **Org-wide ([Presets](@/environments/presets.md)):** save a shared hosted template (`cw preset create team-web --image workspace --ttl 2h`) so teammates create from `--preset team-web`.

## What's isolated (and what isn't)

- **Kernel & Docker:** the VM has its own Linux kernel and its own Docker daemon. Root inside the VM is never root on your machine.
- **Credentials:** without `--profile`, no provider credentials, SSH keys, or application secrets exist in the VM.
- **Network:** outbound internet is `open` by default. Add `--policy locked` (or a custom allowlist) to restrict network access; see [Egress policies](@/secrets/egress.md).
- **Keep it off your machine entirely:** drop `--local` to run the same workflow in a hosted sandbox.

## Related

- [Environments](@/environments/_index.md#where-it-runs)
- [`codewire.yaml`](@/environments/codewire-yaml.md) and [Presets](@/environments/presets.md)
- [Security model](@/reference/security.md)
