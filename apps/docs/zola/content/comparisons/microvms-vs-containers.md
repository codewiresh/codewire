---
title: MicroVMs vs containers
description: Compare hardware-virtualized Codewire microVMs (Cloud Hypervisor KVM) against shared-kernel Linux containers for untrusted agent code, Docker-in-sandbox, systemd, and live forks.
updated: 2026-12-16
weight: 1
---

Codewire runs every cloud sandbox and local VM in its own hardware-virtualized microVM (Cloud Hypervisor on KVM for Linux and cloud, Virtualization.framework on Apple Silicon) rather than a shared-kernel container. Each environment gets its own Linux kernel, `systemd`, and Docker daemon without sharing a kernel with your host or another tenant. This page compares that boundary against Docker and Kubernetes containers for coding agents, untrusted repositories, and evaluation harnesses.

## Side-by-side comparison

| Dimension | Codewire microVMs | Shared-kernel containers (Docker / OCI) |
| --- | --- | --- |
| **Kernel boundary** | Dedicated Linux kernel per VM behind hardware virtualization (KVM / Virtualization.framework); optional AMD SEV-SNP confidential tier | Shared host Linux kernel; a single kernel privilege-escalation vulnerability reaches every container on the node |
| **Docker & Buildx inside** | Real Docker Engine inside the guest VM with zero host Docker socket exposure | Requires privileged mode, DinD workarounds, or mounting the host Docker socket (which grants host root) |
| **`systemd` & background services** | Full `systemd` as PID 1 (`systemctl`, Postgres, Redis, language servers) out of the box | Usually a single foreground process; running `systemd` requires extra privileges or custom init hacks |
| **Root inside the sandbox** | Passwordless `sudo` inside the VM affects only that VM's disks and memory | Root inside a container risks host escapes unless heavily restricted by seccomp/userns, which breaks developer tools |
| **Live memory suspend, checkpoints & forks** | Native VM memory + device + disk suspend/resume, in-place [`cw checkpoint`](@/reference/cli/environments.md#cw-checkpoint-cloud-local), and [`cw fork`](@/reference/cli/environments.md#cw-fork-cloud) | CRIU checkpointing is fragile with open sockets, namespaces, and nested processes |
| **Credential & egress boundary** | Host-side [credential proxy](@/secrets/credential-proxy.md) swaps `cwp1_` placeholders outside the VM; [egress policy](@/secrets/egress.md) enforces per-sandbox allowlists at the host boundary | Often relies on plain environment variables inside the container and cluster-wide network policies |
| **Startup speed** | Sub-second from warm pools for `standard` hosted microVMs; pre-built [warm snapshots](@/environments/presets.md#warm-builds-with-snapshots) skip dependency installs | Fast when the image is cached locally; slower if every run reinstalls dependencies |

## Why containers break down for coding agents and evals

1. **Agents need real developer tools.** Coding agents routinely run `docker compose up`, `apt-get install`, `strace`, `gdb`, and background servers. Locking down a container enough to contain untrusted code usually disables those exact capabilities, while enabling them weakens isolation back toward the host.
2. **Kernel bugs cross container boundaries.** A container is a set of Linux namespaces and cgroups sharing one kernel. When an agent installs a compromised `npm` or `pip` package or runs model-generated C/Rust/Python code in an eval, a microVM puts a hardware virtualization boundary between the guest kernel and the host.
3. **Secrets in container env vars leak on the first `env` call.** In a typical container setup, `ANTHROPIC_API_KEY` or `GITHUB_TOKEN` sits in `/proc/self/environ`. In Codewire, provider credentials and host-bound secrets stay outside the VM; the guest sees only `cwp1_` placeholders that the host-side front door swaps on bound HTTPS requests.

## When a container is still the right fit

Containers remain the right packaging format for building and shipping images. Codewire accepts standard OCI container images (`--image python:3.12-slim`, `--image node:24-slim`, or your own registry image) and boots them inside a microVM, so you keep your existing `Dockerfile` workflow while gaining VM-level isolation at runtime.

If you are running trusted, static production microservices where you control every line of code and do not need nested Docker or live VM forks, standard Kubernetes containers are simpler and have lower per-pod memory overhead than a full guest kernel.

## Related

- [Security model](@/reference/security.md) for the exact hosted, local VM, and credential-proxy boundaries
- [Benchmarks](@/benchmarks/_index.md) to measure microVM Burst-100 TTI, snapshot boot, and live-fork latency yourself
- [Evals & RL](@/use-cases/evals-and-rl.md) for high-concurrency benchmark and RL patterns
