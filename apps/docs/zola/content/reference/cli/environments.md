---
title: Environments
description: CLI reference for create, fork, ls, info, trust, start, stop, restart, rm, update, resize, ports, local-https, cp, checkpoint, snapshots, presets, and setup.
updated: 2026-12-22
weight: 2
aliases: ["/cli/environments"]
---

Environment commands are top-level. Pass `--local` or `--cloud` (before or after the command) to target one placement explicitly; without either, `cw` checks hosts, local VMs, and your current org and refuses ambiguous names.

## cw create

```sh
cw create [REPO_URL]... [OPTIONS]
```

Creates a cloud sandbox (default) or local VM (`--local`) from the nearest [`codewire.yaml`](@/environments/codewire-yaml.md) plus flags (flags win). Repositories use `URL[@branch][::/workspace/path]`.

| Flag | Meaning |
| --- | --- |
| `--name NAME` | Environment name |
| `--type sandbox\|host` | VM sandbox (default) or untrusted-isolation host session (`--local` only) |
| `--image IMAGE` | OCI image (`workspace` default) |
| `--preset SLUG`, `--preset-id ID` | Cloud: create from an org preset |
| `--repo URL`, `--branch B` | Clone repositories (replaces `codewire.yaml` list) |
| `--file FILE`, `--no-file`, `--no-local-file` | Explicit YAML file(s) (repeatable), flags-only, or skip `codewire.local.yaml` |
| `--path PATH` | Local: project folder (default `.`) |
| `--path-mode mount\|copy\|clone\|empty` | Local: live mount (default), one-time copy, Git clone, or empty. Use `clone`/`copy` for untrusted code |
| `--cpu`, `--memory`, `--disk` | Resources (e.g. `--cpu 2 --memory 8GB --disk 40GB`; cloud disk ≤ 200 GiB) |
| `--docker-disk SIZE`, `--no-docker` | Local: Docker disk size (default 8 GiB) or disable Docker (and root on non-systemd images) |
| `--install CMD`, `--startup CMD` | One-time install command and per-start script |
| `--env KEY=VALUE` | Cloud: plain saved env vars (repeatable; use `cw secrets` for secrets) |
| `--profile NAME`, `--no-profile` | Credential profile (`NAME`, `local:NAME`, `platform:NAME`) or none |
| `--secrets NAME`, `--user-secrets local\|platform`, `--org-secrets` | Application secret sources |
| `--ttl 8h`, `--isolation standard\|confidential` | Cloud: auto-delete lifetime and isolation tier |
| `--on host:NAME` | Preview: place on an enrolled org host ([Hosts](@/reference/cli/hosts.md)) |
| `--network NAME`, `--no-network` | Attach to a Mesh network or none |
| `--no-wait`, `--write-preset`, `--save-preset NAME` | Cloud: return immediately, write `./codewire.yaml`, or save as preset |
| `-y, --yes`, `--output json` | Skip interactive review prompts / JSON output |

## cw fork (cloud)

```sh
cw --cloud fork ENV [--name NEW] [--no-wait] [-o json]
cw --cloud fork ENV --count N [--name-prefix PREFIX]
```

Creates a direct ephemeral live fork of a running or suspended `standard` cloud Sandbox, cloning its live VM memory, running processes, and disk into a new Sandbox without saving a named snapshot. Each fork receives a fresh ID, name, preview URL, SSH host key, tailnet IP, and per-Pod interception CA. Only the source Sandbox's creator may fork it; secrets and credential profiles are never inherited silently.

| Flag | Meaning |
| --- | --- |
| `--name NAME` | Name for a single fork (default `ENV-fork-XXXX`) |
| `--count N` | Create `N` forks (`1` to `16`, named `ENV-fork-1` … `ENV-fork-N` unless `--name-prefix`) |
| `--name-prefix PREFIX` | With `--count`, name the forks `PREFIX-1`, `PREFIX-2`, … |
| `--ttl DURATION` | Auto-delete lifetime (e.g. `1h`, `30m`) |
| `--idle-stop`, `--idle-suspend`, `--idle-hibernate` | Inactivity timeouts (`5m` to `7d`, `on`, or `off`; inherit from source by default) |
| `--label KEY=VALUE` | Label the fork (repeatable) |
| `--profile NAME` | Explicit platform credential profile (never inherited from source) |
| `--secrets NAME`, `--user-secrets platform`, `--org-secrets` | Explicit application secret sources (never inherited from source) |
| `--network NAME`, `--no-network`, `--policy POLICY` | Mesh network and outbound network policy |
| `--no-wait`, `-y, --yes`, `-o, --output json` | Return immediately without waiting / skip prompts / JSON output |

Stopped cloud Sandboxes fork from a disk snapshot (`cw --cloud snapshot create ENV` + `cw --cloud create --snapshot NAME`). Local VMs fork from a local checkpoint or snapshot (`cw create --local --checkpoint NAME` or `--snapshot NAME`).

## cw ls, info, trust

```sh
cw ls [--type sandbox|host] [--state STATE] [--label KEY=VALUE]... [-a|--all] [--output json]   # alias: list
cw ls ENV [--output json]
cw info ENV
cw trust ENV                                     # isolation & digest evidence (cloud/host)
```

Lists all environments across placements (`›` marks `cw use`; `--all` includes destroyed cloud sandboxes). With `ENV`, lists sessions. If one location is unreachable, `cw ls` prints the rest, names the missing location, and exits non-zero.

## cw start, stop, restart, rm

```sh
cw start ENV [--start-with-uncleared-disk]
cw stop ENV
cw restart ENV                                   # local VMs & hosts only
cw rm ENV [-y] [--if-exists]                     # non-interactive/JSON requires -y
```

`start` boots a stopped environment (or recovers `error`); cloud `start` waits until Git identity and `startup_script` complete. `stop` works in any non-stopped state (including `error`), releasing compute resources while keeping the disk; `stop`/`start` on an already-stopped/running environment exits `0` in both placements. `cw info` and `cw rm` exit `3` when the named environment does not exist (distinct from `1` for network, auth, or other failures, and `2` for invalid arguments); `cw rm --if-exists` exits `0` without prompting when the environment is already absent. Cloud `create`/`start` with zero credit exits `1` ([When credit runs out](@/organizations/usage.md#when-credit-runs-out)). See [Lifecycle](@/environments/lifecycle.md).

## cw update, resize, refresh-skills

```sh
cw update ENV [--secrets NAME] [--user-secrets local|platform] [--org-secrets] [--clear-secrets]
              [--profile NAME] [--clear-profile] [-y]
cw update ENV --file FILE... [-y] [--output json] # cloud: update startup_script for next start
cw resize ENV [--cpu N] [--memory SIZE] [--disk SIZE] [--force] [--allow-restart] [-y]
cw refresh-skills ENV                            # local VM: re-snapshot codewire.yaml skills
```

`update` changes secret/profile bindings (confirmed restart; disk kept) or a cloud sandbox's `startup_script` via `--file` (all other fields must match; runs on next start). `resize` grows disks only (cloud ≤ 200 GiB); without flags opens a wizard.

## cw ports

```sh
cw ports [ENV]
cw ports ENV --publish PORT [--host-port PORT]                                            # local
cw ports ENV --publish PORT [-l|--label LABEL] [-a|--access creator|org_members|public]   # cloud
cw ports ENV --unpublish PORT [--host-port PORT | --label LABEL]
```

Lists or changes one published port (publishing requires a running environment). See [Ports and preview URLs](@/access/ports.md).

## cw local-https

```sh
cw local-https status | port PORT|off | trust | untrust | rotate
sudo cw local-https setup                        # Linux, once: allow non-root bind on 443
```

Manages local `https://{label}-{env}.cw.localhost` URLs and the user-only local CA ([Ports](@/access/ports.md#local-vm-https-hostnames)).

## cw share (cloud)

```sh
cw share grant ENV --user USER_ID [--permission viewer|operator|owner]   # default viewer
cw share list ENV
cw share revoke ENV --user USER_ID
```

## cw logs --setup, daemon, agent

```sh
cw logs ENV --setup [--follow]                   # cloud provisioning & setup logs (--follow) or local VM install/startup log (last 64 KiB)
cw daemon status|logs|repair [ENV] [--output json]
cw agent info ENV                                # qualified managed agents (cloud)
cw agent observe ENV --request-id UUID           # inspect dropped request without replay (cloud)
```

## cw retry (cloud)

```sh
cw retry ENV [--yes] [--output json]
```

Resumes failed cloud setup from the failing step without recreating the sandbox (retrying from clone re-clones repos after confirmation; local VMs refuse `cw retry`).

## cw extend, protect, unprotect, cancel-delete, prune, nuke

```sh
cw extend ENV [--hours N]                        # cloud: postpone TTL (default 1h)
cw protect ENV | cw unprotect ENV | cw cancel-delete ENV   # cloud
cw prune [--state error,creating,pending] [--dry-run] [-y]
cw nuke [-y]                                     # cloud: delete all org environments (confirmation phrase)
```

## cw prune --local

```sh
cw prune --local [--state error,creating,pending] [--dry-run] [-y]
```

Removes stuck local VMs and unused cached workspace images (retained for up to 2 image repos after VM deletion). Use `--dry-run` to preview freed space.

## cw cp

```sh
cw cp [-r] ./local my-app:/workspace/remote
cw cp [-r] my-app:/workspace/remote ./local
```

Streams files or (with `-r` / `--recursive`) directory trees in or out (local VMs restrict guest paths to `/workspace`; cloud uploads > 64 MiB resume automatically). See [SSH, VS Code & files](@/access/ssh-and-vscode.md).

## cw checkpoint (cloud & local)

```sh
# Hosted standard cloud Sandboxes (up to 10 per Sandbox; in-place restore only)
cw --cloud checkpoint save ENV [--name NAME]                 # alias: create
cw --cloud checkpoint ls [--env ENV]                         # alias: list
cw --cloud checkpoint inspect NAME [--env ENV]
cw --cloud checkpoint restore NAME [--env ENV] [--yes] [--allow-cold-fallback]
cw --cloud checkpoint rm NAME [--env ENV]                    # aliases: remove, delete

# Local VMs (Linux or macOS)
cw checkpoint create ENV --name NAME
cw checkpoint ls | inspect NAME | rm NAME
cw checkpoint restore NAME [--yes] [--start-with-uncleared-disk]
cw create --local --checkpoint NAME [--name NEW] [--start-with-uncleared-disk]
```

Captures a running VM's memory, device state, and disks (`restore` reverts in place). Cloud checkpoints attach to one running or suspended `standard` Sandbox (deleted automatically when the Sandbox is destroyed) and pass `--allow-cold-fallback` to restore the checkpoint's disk via a clean cold boot if live memory restore is unavailable. Local checkpoints run on Linux or macOS (`create --checkpoint` forks a copy), are never exported, are excluded from Time Machine, and on macOS require the same macOS build and an unlocked Mac.

## cw use, cw current, cw init

```sh
cw use [ENV] [--local|--cloud]                   # select default environment (interactive picker if omitted)
cw current [-v|--verbose] [--output json]
cw init [REPO_URL]... [--image IMAGE] [--install CMD] [--startup CMD] [--file codewire.yaml] [--force] [-y]
```

## cw shell, vscode, desktop

```sh
cw shell [ENV] [--durable]                       # login shell (10m reconnect window; --durable stays on Ctrl-B d)
cw shell --stdio ENV                             # OpenSSH ProxyCommand
cw vscode [ENV] [--folder /workspace] [--org ORG]
cw desktop [ENV] [--no-open | --status | --stop]
```

See [SSH, VS Code & files](@/access/ssh-and-vscode.md) and [Desktop](@/access/desktop.md).

## cw setup ssh, cw setup rex

```sh
cw setup ssh [--ssh-config-file PATH] [-o OPTION]... [-n|--dry-run]
cw setup ssh remove [-n|--dry-run]
cw setup rex | cw setup rex remove
```

Writes or removes the managed `Host cw-local-*` / `Host cw-cloud-*` SSH config block or Rex Lua plugin ([Rex](@/integrations/rex.md)).

## cw preset (cloud)

```sh
cw preset list | info SLUG|id:ID | rm ID
cw preset create SLUG --image IMAGE [--name N] [--install CMD] [--startup CMD] [--cpu N] [--memory MB] [--disk GB] [--ttl 1h]
```

See [Images & presets](@/environments/presets.md).

## Cloud snapshots

```sh
cw --cloud snapshot create ENV [--name NAME]     # stopped cloud sandbox; private to you
cw --cloud snapshot ls | inspect NAME | rm NAME
cw --cloud create --snapshot NAME [--count N]
```

Saves a stopped cloud sandbox's workspace disk (Codewire-delivered sign-ins are cleared). Stored on the sandbox's storage node without backups; up to 32 snapshots per org, 4 concurrent captures.

## Advanced: `cw access` & `cw runtime`

- `cw --local access ENV` inspects a local environment's access profile.
- `cw runtime info|update|rollback|observe|cancel ENV` swaps the in-VM `cw` binary without restarting (cloud uploads ≤ 100 MB; or `cw stop && cw start` to pick up the current release).
- After upgrading `cw`, run `cw upgrade --vms` to move running local VMs onto the new supervisor ([Update](@/update.md)).
