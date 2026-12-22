---
title: Ports and preview URLs
description: Publish a port inside an environment as an HTTPS preview URL (hosted) or on 127.0.0.1 and *.cw.localhost (local VM).
updated: 2026-12-22
weight: 5
aliases: ["/guides/previews", "/concepts/preview-environments"]
---

Ports inside an environment stay private until you publish them. Publishing a port such as `3000` creates an HTTPS preview URL for a cloud sandbox (scoped to you, your org, or the public), or a `127.0.0.1` and `*.cw.localhost` endpoint for a local VM. Codewire handles routing without opening a firewall or forwarding your Codewire login cookies to the app.

{% figure(source="ports-previews", alt="A browser or script reaches a hosted sandbox over HTTPS through the Preview gateway, which checks creator, org_members, or public access and strips Codewire auth cookies and headers before forwarding to the VM port, returning a sign-in redirect or 401 when denied. For a local VM, traffic stays on 127.0.0.1 or *.cw.localhost directly into the VM port.") %}
  Hosted previews enforce `creator`, `org_members`, or `public` access at the gateway and strip Codewire's own cookies before forwarding to your app. Local VMs bind only to `127.0.0.1` or `*.cw.localhost`.
{% end %}

{% tabs(labels=["Cloud sandbox", "Local VM"]) %}
```sh
cw ports my-app --publish 3000 --label web --access org_members
cw ports my-app
cw ports my-app --unpublish 3000
```

Prints a preview URL like `https://web-28b97-myorg.<preview-domain>`. Servers listening on `127.0.0.1` or `0.0.0.0` inside the sandbox both answer.
<!-- tab -->
```sh
cw ports --local my-app --publish 3000 --host-port 3000   # http://127.0.0.1:3000
cw ports --local my-app
cw ports --local my-app --unpublish 3000
```

`--host-port` defaults to the guest port and binds to `127.0.0.1` only. Servers listening on `127.0.0.1` or `0.0.0.0` inside the VM both answer.
{% end %}

Publishing requires a running environment. You can also declare ports in [`codewire.yaml`](@/environments/codewire-yaml.md) so they publish automatically on creation.

## Hosted sandbox: preview URLs

| Flag | Meaning |
| --- | --- |
| `--label` | 2–22 lowercase letters, digits, or hyphens (default `port-PORT`) |
| `--access` | `creator` (default), `org_members`, or `public` |
| `ENV` or `--in ENV` | Environment name (defaults to `cw use`) |

- **Authentication:** `creator` and `org_members` previews redirect signed-out browsers to sign in; scripts get `401` and can authenticate with `Authorization: Bearer cw_…` ([API keys](@/organizations/api-keys.md)). Codewire strips its own cookies/tokens before forwarding to your app, while passing your app's cookies and `Basic` auth through.
- **WebSockets:** Preview URLs carry application WebSockets (`wss://`) for dev servers (Vite/Next HMR, live reload) and real-time apps under the same authentication, origin, and access-policy rules as HTTP requests. Open WebSockets close automatically if you sign out, your session expires, or the port or access policy changes.
- **Reserved ports:** `2222` (SSH), `5901` (display), and `9222` (unauthenticated browser remote debugging) cannot be published. Reach `5901` and `9222` over an [SSH local forward](@/access/ssh-and-vscode.md#port-forwarding).
- **Dashboard:** the Sandbox page's **Ports** dialog manages the same previews with **Open** and **Copy** buttons.

Declare previews in `codewire.yaml` or a preset:

```yaml
ports:
  - port: 3000
    label: web
    access: org_members
```

## Local VM: host ports

Declare fixed host ports in `codewire.yaml`:

```yaml
ports:
  - host_port: 3000
    guest_port: 3000
```

Host ports listen on `127.0.0.1` only. Nothing else on your LAN can reach them, and the VM's SSH and credential ports cannot be published this way. When one guest port maps to multiple host ports, pass `--host-port` to `--unpublish`.

## Local VM: HTTPS hostnames

Give a local port a `label` in `codewire.yaml` to get an isolated HTTPS hostname per environment (so cookies and sign-ins don't collide across apps on `localhost`):

```yaml
ports:
  - port: 3000
    label: web
```

Served at `https://{label}-{environment}.cw.localhost` while the VM runs, with `X-Forwarded-Proto: https`, `X-Forwarded-Host`, and WebSocket support.

Trust the local-only CA once so your browser accepts `*.cw.localhost`:

```sh
cw local-https trust      # trust CA in your user browser stores
sudo cw local-https setup # Linux only: allow non-root bind on port 443
```

{% details(title="Local HTTPS CA details, ports, and CLI tools") %}
- **Manage the CA:** `cw local-https status` prints the CA path; `untrust` removes it; `rotate` replaces it cleanly. On Linux, `trust` updates user NSS databases (Firefox/Chromium via `certutil`); restart open browsers. On macOS, Safari/Chromium read the login keychain, which `cw` does not modify yet; pass the CA path per CLI command instead.
- **CLI tools:** pass `--cacert PATH` (`curl`), `SSL_CERT_FILE=PATH` (OpenSSL tools), or `NODE_EXTRA_CA_CERTS=PATH` (Node.js). Never install this CA into a system or code-signing trust store.
- **Port 443 conflicts:** if another process uses 443, `cw` offers port `8443` (`:8443` URLs). Change later with `cw local-https port 8443|443|off`.
- **Naming & cookies:** `{label}-{environment}` must be a single valid DNS label (≤ 63 chars, lowercase letters/digits/inner hyphens) and unique across running local VMs. Leave `Domain` unset on app cookies to keep them isolated per environment (setting `Domain=cw.localhost` shares them across local environments).
{% end %}

## Related

- [Preview environments](@/use-cases/preview-environments.md): one sandbox per pull request.
- [Networking](@/agents/mesh.md): Mesh networks and egress policies.
