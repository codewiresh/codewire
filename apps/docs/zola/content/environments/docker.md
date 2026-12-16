---
title: Docker inside an environment
description: Every cloud sandbox and local VM runs its own isolated Docker daemon with no access to your host's Docker socket.
updated: 2026-12-16
weight: 7
aliases: ["/guides/docker"]
---

Every cloud sandbox and local VM runs its own Docker daemon inside the VM. `docker build`, `docker compose up`, and test containers stay isolated inside the VM; your host's Docker socket is never mounted.

```sh
cw run --in app --no-tty -- docker run --rm hello-world
```

On cloud sandboxes, Docker finishes starting moments after the sandbox is reachable; any early `docker` command, install command, or startup script waits up to a minute for it automatically.

## Disk and opting out (local VMs)

| Flag on `cw create --local` | Meaning |
| --- | --- |
| `--docker-disk SIZE` | Separate Docker data disk (default `8 GiB`) |
| `--no-docker` | Disables Docker (and removes guest root/sudo on custom non-systemd images; required for images without Docker tooling) |

## Ports from containers

A container's `-p` port binds inside the VM. Publish it from the environment like any other port (`cw ports app --publish 5432`); see [Ports and preview URLs](@/access/ports.md).

## Root inside a local VM

In a local VM with Docker enabled, the `codewire` user is in the `docker` group and has passwordless `sudo`, so code inside the VM can act as root **inside the VM**.

The VM itself remains the security boundary: guest root can reach only the VM's disks and folders you mounted into it, and outbound traffic is still enforced by the host [egress broker](@/secrets/egress.md). Pass `--no-docker` to disable Docker; on custom non-systemd images this also removes root privileges (`sudo` is refused with "no new privileges"), while the default `systemd` workspace image keeps `sudo` and `systemctl` working inside the VM boundary.

## Related

- [Sandboxes](@/use-cases/sandboxes.md)
- [Security model](@/reference/security.md)
