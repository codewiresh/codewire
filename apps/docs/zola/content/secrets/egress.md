---
title: Egress policies
description: Control which internet hosts and ports an environment can reach with built-in open, web, and locked policies or custom allowlists.
updated: 2026-12-18
weight: 5
aliases: ["/networking/egress"]
---

**Egress policies** control which public internet hosts and ports an environment can reach, from open internet access down to locked allowlists for specific APIs and registries. Every policy blocks private networks, loopback, link-local, cloud metadata, your host's own addresses, and all UDP traffic except DNS.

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
