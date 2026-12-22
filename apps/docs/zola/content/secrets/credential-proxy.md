---
title: Credential proxy
description: How Codewire's credential proxy swaps per-environment placeholders on bound HTTPS hosts, redacts responses, and keeps real keys outside the VM.
updated: 2026-12-22
weight: 4
---

Codewire's **credential proxy** keeps provider credentials and host-bound secrets outside the VM. Inside the VM, tools receive only a per-environment `cwp1_` placeholder (or a sign-only `SSH_AUTH_SOCK`). When your VM makes an HTTPS request to a bound host like `api.anthropic.com`, `api.github.com`, or `api.stripe.com`, the proxy swaps in the real key on the outside and redacts it from the response. Even if an agent or compromised dependency dumps every environment variable, it never sees your real keys.

{% figure(source="credential-proxy", alt="Inside the VM, agents, apps, and Git hold only cwp1_ placeholders, host-bound placeholders, or SSH_AUTH_SOCK, while plain application secrets like DATABASE_URL are readable by VM processes. Outside the VM, the Credential proxy reads real API keys, tokens, and SSH keys from the Protected store (platform store, Keychain, or keyring), which never cross into the VM. Outbound HTTPS requests to bound providers like api.anthropic.com, api.github.com, or api.stripe.com swap the placeholder for the real key and redact the real key from responses. Requests to any unbound host bypass the proxy without swapping, so a leaked placeholder grants nothing.") %}
  Real credentials and host-bound secrets stay in the protected store outside the VM. The proxy swaps placeholders only on HTTPS requests to bound hosts and redacts real keys from responses.
{% end %}

Front-door interception is on by default for local VMs and enabled per cloud deployment (where off, cloud sandboxes fall back to loopback routes; see the [Security model](@/reference/security.md)).

## What the VM holds

All stored credentials and secrets are write-only in `cw`. Stock CLIs (`claude`, `codex`, `git`, `gh`) work with no base-URL overrides:

| Kind | Readable in VM? | VM holds | Add / connect |
| --- | --- | --- | --- |
| **Codex / Antigravity sign-in** | No | `cwp1_` placeholder in client auth file (unsigned JWT shape for Codex) | `cw credentials --cloud connect codex\|antigravity --name NAME` |
| **Claude sign-in** | No | `sk-ant-oat01-cwp1_…` in `~/.claude/.credentials.json` | `cw credentials --cloud connect claude --name NAME` |
| **Claude token** | No | `CLAUDE_CODE_OAUTH_TOKEN` (`sk-ant-oat01-cwp1_…`) | `cw credentials --cloud connect claude-token --name NAME` |
| **Anthropic API key** | No | `ANTHROPIC_AUTH_TOKEN` (`sk-ant-oat01-cwp1_…`; `ANTHROPIC_API_KEY` unset) | `cw credentials --cloud add anthropic --name NAME` |
| **GitHub** | No | `GH_TOKEN` (`cwp1_`) + Git HTTPS helper | `cw credentials --cloud connect github --name NAME` |
| **OpenAI / Gemini / Amp API key** | No | `OPENAI_API_KEY` / `GEMINI_API_KEY` / `AMP_API_KEY` (`cwp1_…`) | `cw credentials --cloud add openai\|gemini\|amp --name NAME` |
| **Kimi (Moonshot AI) API key** | No | `MOONSHOT_API_KEY` and `KIMI_API_KEY` (`cwp1_…`) | `cw credentials --cloud add kimi --name NAME` |
| **Z.ai / GLM (Zhipu AI) API key** | No | `ZAI_API_KEY` and `ZHIPU_API_KEY` (`cwp1_…`) | `cw credentials --cloud add zai --name NAME` |
| **SSH key** | No | `SSH_AUTH_SOCK` (signatures only) | `cw credentials --cloud generate ssh --name NAME` |
| **Host-bound app secret** | No | `<prefix>cwp1_` under its key name | `cw secrets --cloud --project NAME set KEY --host HOST` |
| **Plain app secret** | **Yes** | Real value under its key name | `cw secrets --cloud --project NAME set KEY` |

{% aside(kind="note") %}
Anthropic placeholders keep their form's provider prefix (`sk-ant-oat01-cwp1_…` in Claude Code's login file, `CLAUDE_CODE_OAUTH_TOKEN`, and `ANTHROPIC_AUTH_TOKEN`, or `sk-ant-api03-cwp1_…` for `ANTHROPIC_API_KEY`) so tools that check a key's shape accept them. Because they start with Anthropic's real token prefix, secret scanners will flag a committed placeholder, GitHub push protection may block a push containing one, and partner scanning may report it to Anthropic. All of these are harmless: a placeholder grants nothing outside its own environment's front door.
{% end %}

## When a swap happens

All three conditions must hold:

1. **HTTPS (TCP 443) to a bound host** (e.g. `api.anthropic.com`, `api.openai.com`, `chatgpt.com`, `github.com`, `api.github.com`, `generativelanguage.googleapis.com`, `ampcode.com`, `api.moonshot.ai`, `api.kimi.com`, `api.moonshot.cn`, `api.z.ai`, `open.bigmodel.cn`, or your `--host` DNS name).
2. **TLS SNI and HTTP `Host` match** in canonical lowercase (no deeper subdomains, trailing dots, or IDN look-alikes).
3. **Exact per-environment placeholder in the expected auth header** (derived via HMAC-SHA256 outside the VM; worthless outside this environment).

Unbound hosts bypass the proxy untouched. Plain HTTP, non-443 ports, conflicting auth headers, or placeholders placed in query strings/bodies are never swapped.

## Live rotation & revocation

Rotating an API key (`cw credentials --cloud rotate NAME`) or revoking a credential (`cw credentials --cloud revoke NAME`) takes effect on the next request without restarting running environments.

## Use on your host without a VM

You can run any local command, interactive shell, or Docker container behind the same credential proxy using `cw proxy` — with the same `--profile`, `--secrets`, `--user-secrets`, `--org-secrets`, and `codewire.yaml` selections as `cw create`:

```sh
cw proxy run claude
cw proxy run --local --profile work --secrets myapp/dev --env-file .env.local pytest
cw proxy shell --profile work --secrets myapp/dev
cw proxy serve --bind container --profile work --secrets myapp/dev
```

Real provider keys and host-bound secrets stay outside the process behind an ephemeral name-constrained TLS proxy (`HTTPS_PROXY` + `SSL_CERT_DIR` / `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE` + scoped Git `sslCAInfo`), while plain secrets, `--env-file`, and `-e / --env` enter as ordinary environment variables. `cw proxy` prevents credential disclosure to child environments, files, logs, and crash dumps without VM isolation; when you also need OS and network confinement, pass the same flags or `codewire.yaml` to `cw create --local` or `cw create --cloud`.

{% details(title="Limits, CA trust, OAuth refresh, and refusal codes") %}
- **CA trust:** Codewire installs a per-boot (local VM) or per-Pod (cloud) CA cert (never its private key) via `NODE_EXTRA_CA_CERTS`, `SSL_CERT_DIR`, `CODEX_CA_CERTIFICATE`, and Git's `http.https://github.com/.sslCAInfo`.
- **Managed OAuth refresh:** token refresh calls to `platform.claude.com/v1/oauth/token`, `auth.openai.com/oauth/token`, or `oauth2.googleapis.com/token` are answered locally with the placeholder while the broker refreshes the real login outside the VM.
- **Size limits:** 4 MiB HTTP request body (16 KiB for OAuth refresh; Git smart-HTTP push/fetch streamed with no 4 MiB cap), 256 MiB streamed response body with byte-bounded redaction, 2,048-byte URL path / 4,096-byte query, methods `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`.
- **Your own key on a bound host:** local VMs forward requests with your own key untouched under the egress policy; cloud sandboxes refuse them (`selected_credential_only`) while the managed slot is selected.
- **Refusals:** Codewire never answers HTTP `401` on its own refusals. Each refusal on an intercepted host carries a `Codewire-Refusal` header and a plain-text `Codewire: …` body with a `Fix: …` command where one applies, without echoing credential names, IDs, or request values. Common codes: `credential_revoked`, `credential_expired`, `credential_needs_reconnect` (403, points to `cw credentials --local|--cloud list`), `no_credential_selected` (403, points to `cw credentials --local|--cloud profiles list`), `name_not_allowed` (403, policy refuses an own-key request on a bound host), `credential_conflict` (400, multiple auth headers), `placeholder_outside_binding` / `placeholder_outside_route` (403, wrong location), and `selected_credential_only` (403).
{% end %}
