---
title: Egress policies
description: Control which internet hosts and ports an environment can reach with built-in open, web, and locked policies or custom TCP and opt-in UDP allowlists.
updated: 2026-12-26
weight: 5
aliases: ["/networking/egress"]
---

**Egress policies** control which public internet hosts and ports an environment can reach, from open internet access down to locked allowlists for specific APIs and registries. Every policy blocks private networks, loopback, link-local, cloud metadata, and your host's own addresses. Non-DNS UDP traffic is blocked by default on built-in and TCP-only policies, and can be enabled per destination and port with opt-in UDP rules in custom policies.

## Built-in policies

```sh
cw --local policy list
```

| Policy | Outbound access |
| --- | --- |
| `open` *(default)* | Any public destination on any TCP port |
| `web` | Any public destination on TCP `22`, `80`, and `443` |
| `locked` | Nothing, except model providers of your selected credentials |

Test any destination against a policy with `cw policy check`:

```sh
cw --local policy check web example.com:8080     # Refused (port not allowed)
cw --local policy check open 192.168.1.10:443    # Refused (protected address)
```

## Custom allowlists

Create a policy starting from `locked` and allow specific hosts, then attach it at create time:

{% tabs(labels=["Cloud sandbox", "Local VM"]) %}
```sh
cw --cloud policy create web-only --allow github.com
cw create --cloud --name app --policy web-only
cw --cloud policy ls
```

Check enforcement on a sandbox with `cw info NAME`. Cloud policies are enforced only on deployments with hosted egress enabled (commands warn when it is off). Under `locked`, workloads inside a cloud sandbox also cannot reach Codewire's API, dashboard (`codewire.sh`), or previews (`*.cwpreview.sh`). Allow `codewire.sh` in a custom policy if `cw` runs inside the sandbox (`cw shell`, `cw exec`, SSH, previews, and Mesh from outside keep working).
<!-- tab -->
```sh
cw --local policy create web-only \
  --allow 'github.com,*.githubusercontent.com,pypi.org,files.pythonhosted.org'
cw create --local --name app --policy web-only
```

You can also name a policy in `codewire.yaml` via `network: {policy: web-only}` (`--policy` wins over the file). Update rules with `cw --local policy allow` / `deny` / `rm` / `delete`.
{% end %}

`cw --local policy` and `cw --cloud policy` are separate stores; omitting the flag targets `--local`.

## Opt-in outbound UDP

Built-in policies (`open`, `web`, and `locked`) and TCP-only custom policies block all non-DNS UDP traffic. For workloads that need outbound UDP (such as WebRTC/STUN/TURN, game servers, or custom UDP protocols), add explicit `udp:` rules with explicit ports in a custom policy:

{% tabs(labels=["Cloud sandbox", "Local VM"]) %}
```sh
cw --cloud policy create webrtc --allow udp:stun.example.org:3478
cw --cloud policy allow webrtc udp:turn.example.org:5349
cw --cloud policy check webrtc udp:stun.example.org:3478
cw create --cloud --name voice --policy webrtc

# Or opt into broad public outbound UDP (for WebRTC ICE peers, WireGuard, or game dev):
cw --cloud policy create wireguard --allow-udp
```

You can also create and edit opt-in UDP rules in the dashboard under **Settings → Network policies** by selecting **UDP (opt-in)** and entering one or more explicit ports, and verify destinations with `udp:HOST:PORT` in **Check a destination**.
<!-- tab -->
```sh
cw --local policy create webrtc --allow udp:stun.example.org:3478
cw --local policy allow webrtc udp:turn.example.org:5349
cw --local policy check webrtc udp:stun.example.org:3478
cw create --local --name voice --policy webrtc

# Or opt into broad public outbound UDP (for WebRTC ICE peers, WireGuard, or game dev):
cw --local policy create wireguard --allow-udp
```
{% end %}

- **Explicit ports required for scoped rules:** unlike TCP rules (which default to ports `22`, `80`, and `443` when omitted), every `udp:TARGET:PORT` rule and `cw policy check` for `udp:` requires an explicit port. For workloads that dial arbitrary public UDP peers and ports, pass `--allow-udp` on `cw policy create` / `allow` (and `cw policy rm POLICY --allow-udp` to turn it off); external UDP port `53` stays refused so guest DNS always traverses Codewire's resolver.
- **Protected addresses stay blocked:** private/RFC1918, loopback, link-local, cloud metadata, host, and cluster addresses are refused for UDP identically to TCP.
- **Intercepted-host UDP 443 protection:** UDP port `443` (QUIC) to any host intercepted by Codewire's credential front door (model providers, GitHub, or host-bound secret hosts) is always refused at runtime even when a policy allows UDP on `443`, so HTTP/3 clients fall back to intercepted TCP HTTPS without sending credential placeholders over QUIC.
- **Per-Sandbox flow and rate limits:** outbound UDP uses bounded per-Sandbox flow tracking and packet/byte rate limits; excess flows or datagrams are dropped without affecting TCP or DNS.

## How policies interact with credentials

- **Model providers (selected in your profile):** reachable even under `locked`, because Codewire sends those requests from outside the environment through its broker. To block a provider in one local VM without revoking the credential everywhere, add a deny rule to a local policy (which starts from `locked`) and attach it to that VM:
  ```sh
  cw --local policy create no-claude
  cw --local policy deny no-claude api.anthropic.com
  cw --local update app --policy no-claude
  ```
  Remove the deny rule with `cw --local policy rm no-claude api.anthropic.com`. To stop a provider everywhere a credential is used, revoke it with `cw credentials --local revoke NAME`.
- **GitHub (`git` and `gh`):** follows the network policy. Under `locked` or a custom policy, allow both `github.com` and `api.github.com`:
  ```sh
  cw --local policy allow web-only github.com,api.github.com
  ```
- **Your own API keys (not in a Codewire profile):** follow the network policy like any other host. Allow the provider host explicitly (for Codex workspace hosts, use `*.chatgpt.com`).

{% details(title="Local VM architecture and upgrade notes") %}
A local VM has no direct network device: TCP and DNS pass through a confined network worker and egress broker on your host. If either stops, the VM fails closed (`error`) until you stop and start it.

After upgrading `cw`, VMs that were already running keep using the prior version's background services until stopped once.

Egress controls outbound destinations, not credential mediation; keeping provider keys out of the VM is handled separately by [Secrets and credentials](@/secrets/_index.md). For Docker inside a VM, see [Docker inside](@/environments/docker.md).
{% end %}
