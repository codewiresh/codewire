---
title: Lifecycle
description: Stop, start, resize, protect, expire, and remove cloud sandboxes and local VMs.
updated: 2026-12-18
weight: 5
aliases: ["/guides/lifecycle"]
---

Stop a sandbox when you step away so you stop paying for compute, and pick up right where you left off with `/workspace` and `/home/codewire` intact. When you are done with an environment, remove it to delete both the VM and its disk.

{% figure(source="environment-lifecycle", alt="State diagram of an environment lifecycle: cw create transitions into Running; cw stop transitions from Running to Stopped while keeping the disk; cw start boots a Stopped environment back to Running; cw rm or TTL expiry transitions Running or Stopped to Removed, deleting both VM and disk.") %}
  `cw stop` releases compute while keeping `/workspace` and `/home/codewire` intact so `cw start` resumes with the same disk and ports. `cw rm` or TTL expiry removes both VM and disk.
{% end %}

```sh
cw stop app                        # keeps disk, releases compute
cw start app                       # boots again with the same disk and ports
cw resize app --cpu 4 --memory 8GB -y
cw rm app                          # deletes VM and disk (host folder untouched)
```

## Stop and start

- `cw stop` works in any non-stopped state (including `error`), ending the VM and releasing its compute resources while keeping the disk. It sends `SIGTERM`, waits up to 5 seconds, and powers off the VM. Session logs stay readable with `cw logs`.
- On cloud sandboxes, `cw stop` waits up to 3 minutes for the stop to complete so you can chain `cw stop app && cw start app`.
- `cw start` waits until Git identity and `startup_script` finish, so your next command can run immediately. Background any long-running servers in `startup_script` ([Services after a start](@/environments/codewire-yaml.md)).

See [Environment statuses](@/reference/errors.md) for every state reported by `cw info ENV`.

## Resize

```sh
cw resize app --cpu 4 --memory 8GB --disk 40GB -y
```

- `--disk` grows the disk only (disks never shrink).
- A running local VM restarts to apply changes; a running cloud sandbox with active sessions requires `--force`. Without flags, `cw resize` prompts interactively.

## Remove and prune

- `cw rm app` deletes the VM and its disks immediately. A local VM's mounted project folder on your host is never touched.
- Removing a local VM keeps the cached workspace image (up to two image repositories) so the next create skips downloading. Run `cw prune --local` to reclaim cached images and stuck VMs ([CLI reference](@/reference/cli/environments.md#cw-prune-local)).

## Cloud sandboxes: TTL and protection

Give a sandbox an automatic lifetime, extend it, or protect it from deletion:

```sh
cw create --name web-app --image workspace --repo https://github.com/octocat/Hello-World --ttl 1h
cw extend web-app --hours 2        # postpone auto-deletion
cw protect web-app                 # block cw rm and TTL expiry
cw unprotect web-app               # allow deletion again
```

`cw prune` removes stuck environments and `cw cancel-delete` cancels a pending cloud deletion ([CLI reference](@/reference/cli/environments.md#cw-extend-protect-unprotect-cancel-delete-prune-nuke)).

{% aside(kind="caution") %}
**Single copy of cloud disks during the beta:** a cloud sandbox's workspace disk (and its snapshots) currently lives as a single copy on one host with no backup. If that node is lost, the workspace's disk is lost with it and the sandbox starts fresh on another node. Push important work to Git often or copy files out with `cw cp` ([Files](@/access/ssh-and-vscode.md)). `cw protect` prevents accidental deletion, not node loss or hardware failure.
{% end %}

## FAQ

**Can I change an environment after creating it?** Yes: resize (`cw resize`), update secrets/profile (`cw update ENV`), publish ports (`cw ports`), or update a cloud sandbox's `startup_script` with `cw update ENV --file codewire.yaml` (runs on next start; other fields must match). For a different image or repos, create a new environment.

**What happens to my data when I stop an environment?** `/workspace` and `/home/codewire` are kept and compute stops billing. Removing deletes the disk.

**An environment is stuck.** Check `cw info ENV`, inspect/repair the daemon with `cw daemon status ENV` and `cw daemon repair ENV`, or stop and start it. For local VMs, see [Troubleshooting](@/reference/troubleshooting.md).
