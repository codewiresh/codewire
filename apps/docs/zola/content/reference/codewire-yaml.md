---
title: codewire.yaml keys
description: Every key codewire.yaml accepts, with its type and limits.
updated: 2026-12-05
weight: 2
---

How Codewire finds and uses the file is in
[`codewire.yaml`](@/environments/codewire-yaml.md).

Unknown keys are rejected (legacy top-level `agents` and `install_agents` keys
are silently ignored, because workspace images carry the agent tools). The same
keys apply in `codewire.local.yaml` and in every file merged with repeated
`--file`; see [Override files](@/environments/codewire-yaml.md#override-files).

| Key | Type | Notes |
| --- | --- | --- |
| `version` | integer | `1` |
| `preset` | string | a preset slug the platform resolves |
| `image` | string | `workspace` for the Codewire image, or any OCI reference |
| `repositories` | list | `source`, optional `branch` or `revision`, `destination` under `/workspace` or `/workspace` itself, optional `known_hosts` lines for SSH sources other than `github.com`; up to 64; a destination may lie inside another repository's, which is cloned first |
| `working_directory` | string | default `/workspace` |
| `install_command`, `startup_script` | string | install runs once at setup; startup runs at every boot and must finish ([Services after a start](@/environments/codewire-yaml.md)) |
| `environment` | map | plain variables, up to 256; never secret values |
| `secrets` | object | `organization: true`, `user: local|platform`, `project: NAME` |
| `credentials` | object | `profile: NAME`, `local:NAME` or `platform:NAME` |
| `network` | object | local VMs only: `policy: NAME`, the [network policy](@/secrets/egress.md) to select at create: `open`, `locked` or a policy from `cw policy`; `--policy` overrides it. It names a policy and never holds rules |
| `ports` | list | `port` with `label` and `access` for a preview; `host_port` and `guest_port` for a local VM port; on a local VM a `label` also serves the port at `https://{label}-{env}.cw.localhost` when the two form one DNS label |
| `cpu`, `memory`, `disk` | quoted strings | `100m` to `256` CPUs; `128Mi` to `1Ti`; whole GiB from `1Gi` to `16384Gi` |
| `skills` | list | `source: repository` with `path` (relative to `/workspace`), or `source: user` with `name` (from `~/.codewire/skills`); optional `agents` list to target specific agents (defaults to all supported agents). See [Agent skills](@/agents/_index.md) |
| `mounts` | list | local VMs only: `source`, `destination`, `mode: copy|direct`, `read_only` (required for `direct`); a `direct` mount may be `/workspace` itself when it is the only workspace source |
| `workspace.vm_only` | list | local VMs only: folders kept on the VM disk under a live mount; default `node_modules`, `target`, `.venv` |
| `workspace.path_mode` | string | local VMs only: `mount`, `copy`, `clone` or `empty`, the default for `--path-mode`, which overrides it; with repositories, `mount` or `clone` |

## How values are read

Codewire reads the file as YAML 1.2. Only `true` and `false` are booleans, so
`yes`, `no`, `on` and `off` are the words written. In a string, such as an
`environment` value, numbers stay the text written: `0755`, `1:30` and `8080`.

An `environment` variable needs a value. `~`, `null` or nothing after the colon
is refused with the variable's name and line; write `"~"` in quotes for a
literal tilde, or `""` for an empty value. In an override file, `null` still
removes a key.

Merge keys (`<<`), a key written twice, and tags such as `!include` are
refused.

Keep secret values, key file paths and store references out of this file:
`secrets`, `credentials` and `network` select by name only.
