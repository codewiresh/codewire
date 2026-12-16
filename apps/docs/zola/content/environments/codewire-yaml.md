---
title: codewire.yaml
description: Describe an environment once in codewire.yaml so cw create builds it the same way locally or on the platform.
updated: 2026-12-16
weight: 1
aliases: ["/guides/project-file", "/environments/services"]
---

Check a `codewire.yaml` into your project root so everyone gets the same image, setup commands, resources, and ports with a single `cw create`.

```sh
cw init                                                  # generate codewire.yaml
cw create --local --name app                             # local VM from nearest codewire.yaml
cw create --cloud --name app                             # hosted sandbox from the same file
cw create --cloud --name app --file codewire.ci.yaml     # explicit file
cw create --cloud --name app --image workspace --no-file # flags only
```

## Example

```yaml
version: 1
image: workspace
working_directory: /workspace/app

repositories:
  - source: https://github.com/owner/app
    branch: main
    destination: app

install_command: pnpm install
startup_script: cd /workspace/app && setsid pnpm dev > /tmp/dev.log 2>&1 < /dev/null &

environment:
  LOG_LEVEL: info

secrets:
  organization: true
  project: development

credentials:
  profile: platform:work

ports:
  - port: 3000
    label: web
    access: org_members

cpu: "2"
memory: 4Gi
disk: 20Gi

workspace:
  vm_only:
    - node_modules
    - target
    - .venv
```

Unknown keys are rejected. Never put secret values in `codewire.yaml`; select them by name via `secrets` and `credentials`. See [codewire.yaml keys](@/reference/codewire-yaml.md) for every field and limit.

## How files are discovered

- `cw create` searches the current directory (or `--path` for `--local`) upward to the Git root. The nearest `codewire.yaml` wins; nested or cloned repos' files are never merged in.
- If no `image` or `preset` is named, Codewire uses the `workspace` image.
- Existing environments keep the settings they were created with. To update only `startup_script` on a hosted sandbox without recreating it, run `cw update ENV --file codewire.yaml` (runs on the next `cw start`; all other fields must match).

## Override files

For local VMs, `cw create --local` automatically merges a sibling `codewire.local.yaml` over `codewire.yaml`. Keep it out of Git for machine-specific settings (`local:` profiles, extra RAM, `mounts`, host ports). Hosted creates ignore it; `--no-local-file` skips it once.

```yaml
# codewire.local.yaml
credentials:
  profile: local:work
memory: "16Gi"
environment:
  LOG_LEVEL: debug
```

Repeat `--file` to layer variants (e.g. CI or GPU). Named `--file` flags replace auto-discovery:

```sh
cw create --cloud --name ci --file codewire.yaml --file codewire.ci.yaml
```

**Merge rules:** mappings merge by key; later scalars or lists replace earlier ones whole; `key: null` deletes a key.

## Save an existing environment

```sh
cw export ENV                  # writes merged config to ./codewire.yaml
cw export ENV --stdout         # print instead of writing
```

Exports repositories, setup commands, resources, ports, and secret/credential references (never secret values or declared `environment` values).

## Background services (`startup_script`)

Stopping an environment ends all processes (`/workspace`, `/home/codewire`, and Docker containers/volumes persist). `startup_script` runs on `cw create` and every `cw start`.

Because `cw start` waits for `startup_script` to exit, start long-running servers with `setsid` and redirect output (`nohup` alone keeps stdout open and blocks startup):

```yaml
startup_script: |
  docker start db 2>/dev/null || docker run -d --name db -p 5432:5432 -e POSTGRES_PASSWORD=dev postgres:16
  cd /workspace/app && setsid pnpm dev > /tmp/dev.log 2>&1 < /dev/null &
```

Follow startup logs with `cw logs app --setup --follow`, or read the app log with `cw exec --in app -- tail -f /tmp/dev.log`.

## Local-only options & advanced layouts

`mounts`, `workspace.vm_only`, and host ports apply to local VMs only (a cloud create ignores `workspace.vm_only` and refuses `mounts` and host ports).

{% details(title="Repositories inside a repository (nested checkouts)") %}
A repository's `destination` may sit inside another repository (including `/workspace` itself on local VMs and standard-tier cloud sandboxes). Codewire clones the outer repo first, clones inner repos next, and adds inner paths to `.git/info/exclude` so `git status` stays clean.

```yaml
repositories:
  - source: https://github.com/your-org/platform.git
    destination: /workspace/platform
  - source: https://github.com/your-org/web.git
    destination: /workspace/platform/web
```

Tracked paths or files blocking an inner destination fail the create. `mounts` cannot nest with repositories or each other.
{% end %}

{% details(title="Mount a folder as /workspace itself") %}
A single live (`direct`) mount can be `/workspace` itself (no `repositories` or other `mounts` allowed):

```yaml
mounts:
  - source: .
    destination: /workspace
    mode: direct
    read_only: false
```

`workspace.vm_only` folders stay on the VM's disk inside it. Snapshots of such a VM reference the host folder rather than copying it (`--share-mounts` required when creating from the snapshot).
{% end %}

{% details(title="Use your own local checkouts instead of cloning") %}
When `codewire.yaml` lists `repositories`, `cw create --local --path-mode mount` mounts your existing local checkouts instead of cloning them (set `workspace.path_mode: mount` in `codewire.local.yaml` to make this the default, and `--path-mode clone` to override).

Each repository's `destination` must already be a Git checkout inside the mounted folder; `branch` and `revision` are not modified. You can add extra `mounts` outside that folder in `codewire.local.yaml` (up to 16 live mounts total).

For untrusted code, use `--path-mode clone` so the VM cannot modify host files or `.git` hooks.
{% end %}
