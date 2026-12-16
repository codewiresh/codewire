---
title: Environments
description: Isolated Linux VMs on your machine or on the Codewire platform, plus trusted host sessions, all driven by one CLI.
weight: 20
aliases: ["/concepts/placements", "/concepts/environments"]
sort_by: weight
---

An **environment** is an isolated Linux VM with its own kernel, Docker daemon, and persistent `/workspace` disk. Because each branch, PR, or agent gets its own machine, toolchains, containers, and `port 3000` never collide, and nothing touches your host. You use the same `cw` commands whether an environment runs locally on your laptop, in the cloud, or directly on your host:

```sh
cw create --name app --image workspace            # hosted sandbox
cw create --local --name app --path .             # local VM (no account)
cw create --local --type host --name app --path . # trusted host session
```

## Where it runs

**Which one should I pick?**

- **Hosted sandbox:** untrusted code, parallel agents, always-on work, or HTTPS previews for a team.
- **Local VM:** free on your laptop with no account and fast live-mounted edits to a local checkout.
- **Trusted host:** when work must use your machine's own hardware, logins, or tools (no isolation).

| | Hosted sandbox | Local VM | Trusted host |
| --- | --- | --- | --- |
| Runs on | Codewire platform | Linux x86_64 (KVM) or Apple Silicon Mac (macOS 26+) | Your machine, as your user |
| Isolation | Dedicated VM | Dedicated VM | None |
| Account needed | Yes (org, billed/sec) | No | No |
| Durable sessions & logs | Yes | Yes | Yes |
| Managed Codex & Claude | Yes | Yes | Yes (your installed clients) |
| Provider credentials | Platform broker | Host or platform broker | Your own logins |
| SSH, `scp`, VS Code | `cw-cloud-NAME` | `cw-local-NAME` | `cw shell` |
| Ports | HTTPS preview URLs | `127.0.0.1` + `*.cw.localhost` | n/a |
| Docker inside | Yes | Yes | Your host Docker |
| `systemd` (PID 1) | Yes | Yes (default image) | Host |
| Resize | Yes | Yes | n/a |
| Codewire Mesh | Opt-in (`--network cloud:NAME`) | Opt-in (`--network`) | As a member |

### Hosted sandbox

Each hosted sandbox runs in its own VM (Cloud Hypervisor on KVM) with persistent `/workspace` and `/home/codewire` storage, an isolated Docker daemon, and a platform credential broker. Compute is [billed per second](@/organizations/usage.md) while running and stops when you run `cw stop`. During the beta, each cloud disk lives as a single copy on one node with no backup, so losing that node loses the workspace's disk ([Lifecycle](@/environments/lifecycle.md#cloud-sandboxes-ttl-and-protection)).

Hosted-only extras: auto-expiry with `--ttl` / `cw extend`, deletion protection with `cw protect`, and the web dashboard terminal and **Open in VS Code** button.

### Local VM

`cw create --local` runs the same unified `systemd` workspace image and daemon inside a local VM (Cloud Hypervisor on Linux, Virtualization.framework on macOS), booting `systemd` as workspace PID 1 by default (custom non-systemd `--image` overrides boot in ordinary image mode). Your project directory mounts live by default, while heavy folders in `workspace.vm_only` (`node_modules`, `target`, `.venv`) stay on the VM's own disk.

Local credentials stay in your Secret Service or Keychain and reach the VM only through the host broker. On macOS, Time Machine excludes local VM disks, so keep important work in Git or the mounted folder.

### Trusted host session

`--type host` runs sessions as your own user with your own `HOME` and tools. Removing it deletes only Codewire's records, never your project directory.

{% aside(kind="caution") %}
A trusted host session has no isolation. An agent running there can read and modify anything your user account can.
{% end %}

## What's inside an environment

- **Image:** the Codewire workspace image (`workspace`) by default (with `systemd`, Docker, common toolchains, Claude Code, and Codex), or any OCI image.
- **Persistent storage:** `/workspace` and `/home/codewire` survive `cw stop` and `cw start`.
- **Sessions & ports:** durable terminals, background commands, managed agent conversations, and published ports.
- **Daemon:** a `cw` daemon runs inside every environment to serve sessions, SSH/SFTP/SCP (port 2222), and file transfer. Inspect or fix it with `cw daemon status ENV` and `cw daemon repair ENV`.

Describe an environment once in [`codewire.yaml`](@/environments/codewire-yaml.md) so `cw create` reproduces it everywhere.

## Selecting a default environment

```sh
cw use my-app          # default for session commands
cw use --local my-app  # disambiguate when local and cloud share a name
cw current
```

Creating an environment does not select it automatically. Pass `--local` or `--cloud` to any command to target one placement explicitly; see [Lifecycle](@/environments/lifecycle.md) for `stop`, `start`, `resize`, and `rm`.
