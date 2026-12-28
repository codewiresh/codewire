---
title: Mesh networks & your own machines
description: Connect cloud sandboxes, local VMs, and your own Linux machines on one private Mesh network for service-to-service traffic and remote cw --member agents.
updated: 2026-12-28
weight: 3
aliases: ["/networking", "/networking/mesh", "/networking/environment-to-environment", "/networking/your-own-machines"]
---

**Codewire Mesh** puts cloud sandboxes, local VMs, and your own Linux machines onto one private network (direct UDP, UDP relay, or DERP). Members of the same network can reach each other's published ports and drive remote agents with `cw --member`; members of other networks are never reachable.

## Private sandbox-to-sandbox communication

Choose the primitive that matches the traffic—neither requires exposing a public URL:

| Need | Primitive | Commands |
| --- | --- | --- |
| Private TCP, HTTP, WebSocket, or database connections between sandboxes or local VMs | **Codewire Mesh** (this page) | `cw network create`, `cw create --network cloud:NET`, `cw ports ENV --publish PORT`, `cw network connect NODE PORT` |
| Private agent-to-agent tasks, status reports, and durable waits | [Messages & inbox](@/agents/run.md) | `cw msg`, `cw report`, `cw inbox`, `cw wait --message` / `cw wait --inbox` |

## Create a network and join environments {#who-joins}

{% tabs(labels=["Codewire Cloud Mesh", "Self-hosted local Mesh"]) %}
Hosted by Codewire (`mesh.codewire.sh`). Both cloud sandboxes and local VMs can join:

```sh
cw --cloud network create team --org ORG_ID
cw --cloud create --name api --image workspace --network cloud:team
cw --local create --name app --path . --network cloud:team
cw --cloud network nodes --org ORG_ID
```
<!-- tab -->
Runs a standalone Mesh + DERP relay on your own machine (for local VMs and trusted hosts; cloud sandboxes cannot join a local Mesh):

```sh
cw mesh up                                         # --listen / --base-url for remote reachability
cw --local network create team
cw --local create --name app --path . --network local:team
cw mesh status                                     # or: cw mesh down
```
{% end %}

Cloud sandboxes rejoin automatically after `cw start` and carry no user credentials. Local VMs join via `--network`, `CODEWIRE_MESH_NETWORK`, or `cw network use`.

## Connect environment to environment

Members only expose ports published with `cw ports` (default `--access creator` keeps preview URLs private while allowing Mesh members through):

```sh
cw ports api --publish 8000                        # expose port 8000 on api
printf 'GET / HTTP/1.0\r\n\r\n' | cw network connect api 8000
```

`cw network connect NODE PORT` opens a TCP stream on stdin/stdout for `curl`, SSH `ProxyCommand`, database clients, or agents testing a service in another VM.

## Drive your own Linux machines (`cw --member`)

Enroll a trusted Linux host in a Mesh network to run commands, managed agents, and `cw msg` / `cw inbox` on your own build box or GPU machine from another machine:

```sh
cw --member build-box run --name worker --agent codex --detach \
  --prompt 'Run the slow integration suite and report failures.'
cw --member build-box ls
cw --member build-box wait --message MESSAGE_ID --timeout 10m
cw --member build-box logs --session session-UUID
```

`--member` supports `run`, `ls`, `send`, `logs`, `wait`, `stop`, `restart`, `msg`, `steer`, `interrupt`, and `inbox` (using `session-UUID` IDs and `--no-tty`; `attach` is unavailable). Linux hosts only; on macOS, use a local VM instead.

{% aside(kind="caution") %}
A trusted host has no VM isolation. An agent on it can read and modify anything your user account can. See [Environments](@/environments/_index.md#trusted-host-session).
{% end %}

{% details(title="Set up and grant a trusted Linux host member") %}
1. **On the target Linux machine**, create the trusted host and read its control key:
   ```sh
   cw create --local --type host --name build-box --path ~/src/project
   cw control info --environment build-box
   ```
2. **On the controlling machine**, print its identity keys:
   ```sh
   cw member identity
   ```
3. **Back on the target machine**, grant explicit verbs (`read`, `launch`, `input`, `stop`, `managed-launch`, `managed-message`, `managed-steer`, `managed-interrupt`, `managed-stop`, `managed-restart`, `managed-read`) and join Mesh:
   ```sh
   cw control grant --environment build-box --grant-id UUID --org ORG --network NET \
     --caller-key HEX --target-key HEX --allow read,launch,input,stop,managed-launch,managed-message \
     --expected-book-revision N --expected-grant-revision 0
   cw member up build-box --mesh-url URL --org ORG --network NET --enrollment-stdin
   ```
4. **On the controlling machine**, pin the target:
   ```sh
   cw member add build-box --mesh-url URL --org ORG --network NET --environment UUID --node NODE \
     --target-key HEX --target-wg-key HEX --grant-id UUID --grant-revision N
   ```

Manage grants with `cw control list` / `revoke`, and inspect dropped replies with `cw member observe NAME REQUEST_ID`. See [CLI: networking](@/reference/cli/networking.md#trusted-host-members-linux).
{% end %}

## Related

- [Messages, inbox & orchestration](@/agents/run.md)
- [Agentic collaboration](@/use-cases/agentic-collaboration.md)
- [CLI: networking](@/reference/cli/networking.md)
