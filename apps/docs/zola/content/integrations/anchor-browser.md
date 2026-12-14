---
title: Anchor Browser
description: Run agent and automation code in a locked Codewire cloud sandbox or local VM and drive an Anchor Browser cloud session over HTTPS and CDP, with your Anchor API key held outside the VM.
updated: 2026-12-14
weight: 13
---

If your agent needs a real browser that handles bot detection, residential proxies, and live view without running Chromium inside your VM, pair a Codewire sandbox with [Anchor Browser](https://docs.anchorbrowser.io/integrations/sandboxes). Your code runs in a Codewire cloud sandbox or local VM, Chromium runs on Anchor Cloud over HTTPS and Chrome DevTools Protocol (CDP), and your Anchor API key stays outside the VM behind Codewire's [credential proxy](@/secrets/credential-proxy.md).

## What you are integrating

- **Codewire** runs your agent or automation code. The default [`workspace` image](@/environments/presets.md) provides Ubuntu 24.04 with Python 3.12, Node.js 22, Claude Code, and Codex preinstalled. Do not launch Chromium inside the sandbox.
- **Anchor Browser** runs the browser remotely: stealth, proxies, live view, recordings, and session lifecycle.
- **A host-bound Codewire secret** holds `ANCHORBROWSER_API_KEY` outside the VM. Inside the sandbox, `ANCHORBROWSER_API_KEY` holds a per-environment `cwp1_` placeholder. Codewire swaps in the real `anchor-api-key` header only on HTTPS requests to `api.anchorbrowser.io` and redacts the key from responses. Codewire also sets `SSL_CERT_DIR` and `NODE_EXTRA_CA_CERTS` automatically so Python, Node.js, and `curl` trust the front door with no extra environment configuration.
- **An [egress policy](@/secrets/egress.md)** (`anchor-only`) locks outbound traffic from the sandbox to `api.anchorbrowser.io` and `connect.anchorbrowser.io` on TCP port `443`.

## Before you start

- An [Anchor API key](https://app.anchorbrowser.io/api-keys) exported in your host shell as `ANCHORBROWSER_API_KEY`. If you keep your key in `ANCHOR_API_KEY`, alias it first (`export ANCHORBROWSER_API_KEY="$ANCHOR_API_KEY"`), because the Anchor SDK reads `ANCHORBROWSER_API_KEY`.
- Either `cw` [installed](@/install.md) (`cw login` for cloud sandboxes, or `--local` on Linux and macOS), or a Codewire [API key](@/organizations/api-keys.md) (`CODEWIRE_API_KEY` and `CODEWIRE_ORGANIZATION_ID`) for the Python and TypeScript SDKs.

## 1. Store your Anchor key outside the sandbox

Create a secret project named `anchor` and bind `ANCHORBROWSER_API_KEY` to `api.anchorbrowser.io` in the `anchor-api-key` header with `--scheme none` (Anchor sends the raw key value in `anchor-api-key`, without a `Bearer` prefix):

{% tabs(labels=["CLI", "Python SDK", "TypeScript SDK"]) %}

```sh
cw secrets --cloud projects create anchor
printf '%s\n' "$ANCHORBROWSER_API_KEY" | cw secrets --cloud --project anchor set ANCHORBROWSER_API_KEY \
  --host api.anchorbrowser.io --header anchor-api-key --scheme none
```

For local VMs on your machine, replace `--cloud` with `--local` to keep the key in your macOS Keychain or Linux Secret Service.

<!-- tab -->

```python
import os
from codewire import Codewire

with Codewire() as client:
    project = client.secret_projects.create("anchor")
    client.secret_projects.set_secret(
        project["id"],
        "ANCHORBROWSER_API_KEY",
        os.environ["ANCHORBROWSER_API_KEY"],
        binding={
            "hosts": ["api.anchorbrowser.io"],
            "header": {"headers": ["anchor-api-key"], "scheme": "none"},
        },
    )
```

<!-- tab -->

```ts
import { Codewire } from "@codewire/sdk";

const client = new Codewire();
const project = await client.secretProjects.create({ name: "anchor" });
await client.secretProjects.setSecret(project.id, {
  key: "ANCHORBROWSER_API_KEY",
  value: process.env.ANCHORBROWSER_API_KEY!,
  binding: {
    hosts: ["api.anchorbrowser.io"],
    presentation: {
      kind: "header",
      headers: ["anchor-api-key"],
      scheme: "none",
    },
  },
});
client.close();
```

{% end %}

Inside any sandbox created with `--secrets anchor` (or `secrets: "anchor"` in the SDKs), printing `$ANCHORBROWSER_API_KEY` shows only a `cwp1_` placeholder, never your real key. Rotating the secret later applies on the next request without restarting running sandboxes.

## 2. Lock outbound traffic to Anchor

Create an egress policy starting from `locked` that allows only the two hosts Anchor's SDK and CDP client dial from inside the sandbox:

{% tabs(labels=["CLI", "Python SDK", "TypeScript SDK"]) %}

```sh
cw --cloud policy create anchor-only --allow api.anchorbrowser.io,connect.anchorbrowser.io
cw --cloud policy check anchor-only api.anchorbrowser.io:443
cw --cloud policy check anchor-only example.org:443
```

For local VMs, replace `--cloud` with `--local`.

<!-- tab -->

```python
from codewire import Codewire

with Codewire() as client:
    client.network_policies.create(
        "anchor-only",
        [
            {"target": "api.anchorbrowser.io", "ports": [443]},
            {"target": "connect.anchorbrowser.io", "ports": [443]},
        ],
    )
```

<!-- tab -->

```ts
import { Codewire } from "@codewire/sdk";

const client = new Codewire();
await client.networkPolicies.create("anchor-only", [
  { target: "api.anchorbrowser.io", ports: [443] },
  { target: "connect.anchorbrowser.io", ports: [443] },
]);
client.close();
```

{% end %}

| Host | Port | Purpose |
| --- | --- | --- |
| `api.anchorbrowser.io` | `443` | Session lifecycle, web tasks, and Anchor's hosted MCP servers. Codewire swaps in `anchor-api-key` here. |
| `connect.anchorbrowser.io` | `443` | CDP WebSocket (`wss://connect.anchorbrowser.io`) authenticated by the session's own token. |

`live.anchorbrowser.io` does not need to be in the sandbox allowlist because you open the live browser view on your own machine, not from inside the sandbox.

## 3. Build a warm snapshot (optional)

Because `anchor-only` blocks PyPI and npm, preinstalling the Anchor SDK and Playwright's lightweight CDP client once in a [cloud snapshot](@/environments/presets.md#warm-builds-with-snapshots) lets future sandboxes start already locked in a couple of seconds. You do not run `playwright install`, because Chromium runs on Anchor:

```sh
cw create --cloud --name anchor-base --image workspace --no-profile
cw exec --in anchor-base -- sh -c \
  "pip install -q 'anchorbrowser>=1.0' playwright && mkdir -p /home/codewire/anchor && cd /home/codewire/anchor && npm init -y >/dev/null && npm pkg set type=module && npm install --no-audit --no-fund anchorbrowser@^1 playwright-core"
cw stop anchor-base
cw --cloud snapshot create anchor-base --name anchor-sandbox
cw rm --cloud --yes anchor-base
```

Boot locked sandboxes from the snapshot with `cw create --cloud --snapshot anchor-sandbox --secrets anchor --policy anchor-only`, or pass the snapshot ID in `CODEWIRE_ANCHOR_SNAPSHOT` to the SDK examples below.

## 4. Run a web task from a locked sandbox

The runnable Python and TypeScript examples below ensure the host-bound secret and `anchor-only` policy exist, start a sandbox (locked from boot when `CODEWIRE_ANCHOR_SNAPSHOT` is set, or locked with `network_policies.select` right after installing `anchorbrowser` on a fresh `workspace` sandbox), run a web task on Anchor, confirm direct access to `https://example.org` is blocked, and delete both the Anchor session and the Codewire sandbox in `finally`:

{{ sdk_example_tabs(
  labels=["Python", "TypeScript"],
  files=[
    "libs/sdk-examples/anchor-browser/python/anchor_browser.py",
    "libs/sdk-examples/anchor-browser/typescript/anchor_browser.ts"
  ],
  syntaxes=["python", "typescript"]
) }}

Run either example with your Codewire and Anchor API keys:

```sh
export CODEWIRE_API_KEY=cw_...
export CODEWIRE_ORGANIZATION_ID=...   # from cw org list
export ANCHORBROWSER_API_KEY=...      # required on the first run to store the secret
```

{% tabs(labels=["Python", "TypeScript"]) %}

```sh
python libs/sdk-examples/anchor-browser/python/anchor_browser.py
```

<!-- tab -->

```sh
cd libs/sdk-ts && npm ci --install-links && npm run build && cd -
cd libs/sdk-examples/anchor-browser/typescript && npm ci --install-links && npm start
```

{% end %}

{% aside(kind="caution") %}
Use `client.tools.perform_web_task` (Python) and `Tools.performWebTask` (TypeScript), or Playwright over `session.data.cdp_url`, when `ANCHORBROWSER_API_KEY` is host-bound. The convenience wrappers `client.agent.task` and `agentTask` place `ANCHORBROWSER_API_KEY` in the CDP URL query string sent to `connect.anchorbrowser.io`, and Codewire refuses placeholders placed in query strings or sent to unbound hosts (`placeholder_outside_binding`).
{% end %}

## 5. Drive the browser directly with Playwright over CDP

For step-by-step browser control from inside the sandbox, create an Anchor session through the proxy and connect Playwright directly to `session.data.cdp_url`. The returned `cdp_url` authenticates to `connect.anchorbrowser.io` with a short-lived session token and carries no API key:

{% tabs(labels=["Python", "Node.js"]) %}

```python
from anchorbrowser import Anchorbrowser
from playwright.sync_api import sync_playwright

client = Anchorbrowser()
session = client.sessions.create_session(
    session={"timeout": {"max_duration": 10, "idle_timeout": 3}}
)
try:
    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(session.data.cdp_url)
        context = browser.contexts[0]
        page = context.pages[0] if context.pages else context.new_page()
        page.goto("https://books.toscrape.com")
        print("title:", page.title())
        print("first book:", page.get_attribute("article.product_pod h3 a", "title"))
        browser.close()
finally:
    client.sessions.delete_session(session.data.id)
    print("anchor session ended")
```

<!-- tab -->

```js
import { client, Sessions } from "anchorbrowser";
import { chromium } from "playwright-core";

client.setConfig({ auth: () => process.env.ANCHORBROWSER_API_KEY });

const session = await Sessions.createSession({
  body: { session: { timeout: { max_duration: 10, idle_timeout: 3 } } },
});
try {
  const browser = await chromium.connectOverCDP(session.data.cdp_url);
  const context = browser.contexts()[0];
  const page = context.pages()[0] ?? (await context.newPage());
  await page.goto("https://books.toscrape.com");
  console.log("title:", await page.title());
  console.log(
    "first book:",
    await page.getAttribute("article.product_pod h3 a", "title"),
  );
  await browser.close();
} finally {
  await Sessions.deleteSession({ path: { session_id: session.data.id } });
  console.log("anchor session ended");
}
```

{% end %}

{% aside(kind="caution") %}
Do not write `session.data.cdp_url` or `session.data.live_view_url` to logs you share. Both carry a session token (`rt`) that grants access to the live browser until the session ends.
{% end %}

## 6. Give Claude Code or Codex Anchor's hosted MCP server

Codewire's `workspace` image ships Claude Code and Codex, and model providers attached through a Codewire [credential profile](@/secrets/credentials.md) remain reachable through Codewire's broker even when the sandbox is locked to `anchor-only`. Register Anchor's hosted MCP server inside the sandbox using the placeholder in `$ANCHORBROWSER_API_KEY`:

```sh
cw create --cloud --name anchor-agent --snapshot anchor-sandbox \
  --profile work --secrets anchor --policy anchor-only
cw exec --in anchor-agent -- sh -c '
  claude mcp add --scope user --transport http anchor https://api.anchorbrowser.io/v1/mcp \
    --header "anchor-api-key: $ANCHORBROWSER_API_KEY"
  claude mcp list
'
```

The MCP config written inside the sandbox holds only the `cwp1_` placeholder, and Codewire's front door swaps in your real Anchor key on every MCP tool call to `api.anchorbrowser.io` (including `/v1/mcp/browser` and `/v1/mcp/actions`).

## Clean up two lifecycles

Stopping or deleting a Codewire sandbox does not end an Anchor Browser cloud session; the remote browser keeps running and billing until it ends or hits its timeout.

- **End the Anchor session** in a `finally` block (`client.sessions.delete_session(session.data.id)` or `Sessions.deleteSession`), and set `timeout.max_duration` and `timeout.idle_timeout` (in minutes) when creating the session as a backstop if the script crashes. Reuse one Anchor session across an agent run rather than creating a new session per page.
- **Confirm zero running Anchor sessions** from inside the sandbox (`curl -fsS https://api.anchorbrowser.io/v1/sessions/all/status -H "anchor-api-key: $ANCHORBROWSER_API_KEY"`) or from your host shell.
- **Stop or delete the Codewire sandbox** with `sandbox.delete()` (SDKs) or `cw rm anchor-agent` (CLI), and pass `timeout` / `--ttl` when creating temporary sandboxes.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `401` from `api.anchorbrowser.io` | Check that the sandbox selected `--secrets anchor` (`secrets: "anchor"`), that `ANCHORBROWSER_API_KEY` was bound with `--host api.anchorbrowser.io --header anchor-api-key --scheme none`, and that requests send `ANCHORBROWSER_API_KEY` (not an unset `ANCHOR_API_KEY`). |
| `placeholder_outside_binding` or `502` on `connect.anchorbrowser.io` | `client.agent.task` or `agentTask` put the placeholder in the CDP query string. Switch to `client.tools.perform_web_task` / `Tools.performWebTask` or connect Playwright to `session.data.cdp_url`. |
| `connect.anchorbrowser.io` refused under custom egress policy | Only `api.anchorbrowser.io` was allowed. Add `connect.anchorbrowser.io` (`cw --cloud policy allow anchor-only connect.anchorbrowser.io`) so Playwright can open the CDP WebSocket. |
| `429 Project ID exceeded browser quota` | Your Anchor project is at its concurrent browser limit. Delete finished sessions or check `/v1/sessions/all/status`. |
