---
title: Agentic collaboration
description: Connect agents, services, and your own machines across cloud sandboxes and local VMs on one private Codewire Mesh network.
updated: 2026-12-16
weight: 4
---

Connect a lead agent in one sandbox, the service it tests in another, and a worker on your own machine on a single private **Codewire Mesh** network. Members reach each other by name and port with no public IP.

{% aside(kind="note") %}
**Pieces used:** **Environments** (`api`, `lead`, `laptop`: cloud sandboxes and local VMs on one Mesh) · **Image** (`workspace`) · **Workspace** (each environment's own `/workspace`) · **Profile & Credentials** (`--profile work` on the agent environment only; service VMs need none).
{% end %}

## 1. Create a network and join environments

{% tabs(labels=["Codewire Cloud Mesh", "Self-hosted local Mesh"]) %}
Hosted by Codewire; both cloud sandboxes and local VMs can join:

```sh
cw --cloud network create docs-collab --org ORG_ID
cw --cloud create --name api --image workspace --network cloud:docs-collab
cw --cloud create --name lead --image workspace --network cloud:docs-collab --profile work
cw --local create --name laptop --path . --network cloud:docs-collab
```
<!-- tab -->
Runs a standalone Mesh + DERP relay on your machine (for local VMs and trusted hosts; cloud sandboxes cannot join a local Mesh):

```sh
cw mesh up
cw --local network create team
cw --local create --name app --path . --network local:team
```
{% end %}

Each environment joins under its own name and rejoins automatically after `cw start`. Invite other machines with `cw network invite` / `cw network join` ([Mesh networks](@/agents/mesh.md#who-joins)).

## 2. Reach one environment from another

Members only expose ports they explicitly publish:

```sh
# In api: start a server and publish its port
cw run --in api --name server --detach -- python3 -m http.server 8000
cw ports api --publish 8000

# From lead: connect over the private Mesh using cw network connect
cw run --in lead --name probe --no-tty -- sh -c \
  'printf "GET / HTTP/1.0\r\n\r\n" | cw network connect api 8000 | sed -n 1p'
```

`cw network connect MEMBER PORT` bridges stdin/stdout to a TCP stream on the target member, so agents, `curl`, SSH `ProxyCommand`, and database clients can all use it. Members of other networks are unreachable.

## 3. Drive agents on your own Linux machine

Enroll a trusted host on your Linux workstation to run remote agent sessions over Mesh with explicit per-caller grants:

```sh
cw --member build-box run --name worker --agent codex --detach \
  --prompt 'Run the slow integration suite and report failures.'
cw --member build-box ls
```

See [CLI: networking](@/reference/cli/networking.md#trusted-host-members-linux) for enrollment and grants.

## Related

- [Coding agents](@/use-cases/coding-agents.md): lead and workers inside one environment.
- [Networking](@/agents/mesh.md)
