---
title: Credential proxy
description: Per-environment placeholders, HTTPS swap rules, response redaction, profiles, live rotation, security limits, and naming rules for Codewire's credential proxy.
updated: 2026-12-01
weight: 4
---

Codewire's credential proxy lets you store a provider credential or host-bound
application secret once and use it across every environment in its scope without
putting the real value inside the environment. Instead of raw tokens, the
environment receives a per-environment placeholder (or an SSH agent socket for
SSH keys), and a TLS front door outside the environment intercepts HTTPS
requests to each selected provider's hosts and swaps in the real value before
forwarding upstream. Front-door interception is on by default for local VMs and
enabled per hosted deployment (on in development deployments; where off, hosted
Sandboxes still use loopback routes and the sign-in direct-delivery exceptions
in the [Security model](@/reference/security.md)).

## Kinds of credential

All stored credentials and secrets are write-only in `cw`: `list` and `get`
show metadata only. Inside an environment, only plain application secrets are
readable; provider credentials and host-bound secrets stay outside.

| Kind | Readable inside | Environment holds | Add / connect | Rotate or replace |
| --- | --- | --- | --- | --- |
| Codex (sign-in) | No | `cwp1_` in `auth.json` + refresh marker | `cw credentials --cloud connect codex --name NAME` | Repeat `connect codex --name NAME` |
| Claude (sign-in) | No | `cwp1_` in `~/.claude/.credentials.json` + refresh marker | `cw credentials --cloud connect claude --name NAME` | Repeat `connect claude --name NAME` |
| Claude (token) | No | `CLAUDE_CODE_OAUTH_TOKEN` (`cwp1_`) | `cw credentials --cloud connect claude-token --name NAME` | Repeat `connect claude-token --name NAME` |
| GitHub | No | `GH_TOKEN` (`cwp1_`) + Git HTTPS helper | `cw credentials --cloud connect github --name NAME` | Repeat `connect github --name NAME` |
| Antigravity (sign-in) | No | `cwp1_` in `0600` OAuth token file | `cw credentials --cloud connect antigravity --name NAME` | Repeat `connect antigravity --name NAME` |
| Anthropic API key | No | `ANTHROPIC_AUTH_TOKEN` (`cwp1_`) | `cw credentials --cloud add anthropic --name NAME` | `cw credentials --cloud rotate NAME` |
| OpenAI API key | No | `OPENAI_API_KEY` (`codewire-managed`) | `cw credentials --cloud add openai --name NAME` | `cw credentials --cloud rotate NAME` |
| Gemini API key | No | `GEMINI_API_KEY` (`cwp1_`) | `cw credentials --cloud add gemini --name NAME` | `cw credentials --cloud rotate NAME` |
| SSH key | No | `SSH_AUTH_SOCK` (signatures only) | `cw credentials --cloud generate ssh --name NAME` or `add ssh --name NAME --key-file PATH` | Generate/import new key and update profile |
| Host-bound secret | No | `<prefix>cwp1_` under its own key name | `cw secrets --cloud --project NAME set KEY --host HOST` | Repeat `cw secrets ... set KEY` |
| Plain application secret | Yes (processes and root) | Real value under its own key name | `cw secrets --cloud --project NAME set KEY` | Repeat `cw secrets ... set KEY` |

Use `--local` instead of `--cloud` for the protected store on your machine
(Linux Secret Service or file store, macOS Keychain). `add` and `connect` accept
every credential type and run that type's flow.

```sh
cw credentials --cloud list                # metadata only
cw credentials --cloud get NAME
cw credentials --cloud rename OLD NEW      # keeps ID and profile links
cw credentials --cloud rotate NAME         # API keys only; sets status Active
cw credentials --cloud revoke NAME [-y]    # stops Codewire use at next request
cw credentials --cloud delete NAME [-y]    # unset from profiles first; revokes active keys
```

`rotate` is refused for sign-ins, Claude setup tokens, and SSH keys.

## How the placeholder works

Each intercepted slot gets a per-environment placeholder: `cwp1_` followed by 43
base64url characters (48 characters total; host-bound secrets may add a
user-chosen prefix before `cwp1_`). It is an HMAC-SHA256 derived from the
environment and slot under a key outside the environment, never stored, and
worthless outside its own environment's front door.

Codewire installs a per-boot (local VM) or per-Pod (hosted Sandbox) CA
certificate—never its private key—via `NODE_EXTRA_CA_CERTS`, `SSL_CERT_DIR`
(appended after `/etc/ssl/certs`, never setting `SSL_CERT_FILE`),
`CODEX_CA_CERTIFICATE` when Codex is selected, and Git's
`http.https://github.com/.sslCAInfo` when GitHub is bound.

### Swap conditions

A swap occurs only when all three hold:

1. **HTTPS (TCP 443) to a bound host.** Only hosts named by your selected
   credentials or bound secrets are intercepted:
   - Anthropic: `api.anthropic.com` (plus `platform.claude.com` for Claude sign-in)
   - Codex: `chatgpt.com`, single-label `*.chatgpt.com`, `auth.openai.com`
   - OpenAI API key: `api.openai.com`
   - GitHub: `github.com`, `api.github.com`
   - Gemini API key: `generativelanguage.googleapis.com`
   - Antigravity: `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, `oauth2.googleapis.com`, `www.googleapis.com`
   - Host-bound secrets: the exact DNS names configured with `--host`
2. **Connection and request host match.** TLS SNI and the HTTP `Host` /
   `:authority` header must both match the bound host in canonical lowercase.
   Deeper subdomains (`a.b.chatgpt.com`), trailing dots, and IDN look-alikes are
   refused.
3. **Exact placeholder in the expected position.** The request carries this
   environment's placeholder in the provider's auth header (or the bound
   secret's declared header, scheme, or Basic auth position).

When Claude Code or Codex refreshes its login at
`POST https://platform.claude.com/v1/oauth/token` or
`POST https://auth.openai.com/oauth/token` with Codewire's managed refresh
marker, the broker answers locally with the placeholder while refreshing the
real sign-in outside the environment.

### What is never swapped

- **Unbound hosts:** traffic to hosts not in your selection bypasses the front
  door; a placeholder sent there grants nothing.
- **Conflicting auth headers:** a placeholder beside a second credential header,
  two placeholders, or repeated auth headers (`credential_conflict`). Codewire
  sets `ANTHROPIC_AUTH_TOKEN` and never `ANTHROPIC_API_KEY` for this reason.
- **Wrong location:** a placeholder in another header, query string, or request
  body (`placeholder_outside_binding` / `placeholder_outside_route`).
- **Disallowed paths:** GitHub requests outside the admitted Git smart-HTTP and
  API grammar (such as `gh run rerun` or Git LFS), and non-token paths on
  `auth.openai.com` or `platform.claude.com`.
- **Your own key on a bound host:** in a local VM, requests with your own key or
  no key are forwarded untouched under the network policy. In a hosted Sandbox,
  they are refused (`selected_credential_only`); leave the managed slot
  unselected to use your own key on that host.
- **Plain HTTP or non-443 ports.**

### Size and stream limits

| Limit | Value |
| --- | --- |
| HTTP request body (model APIs, GitHub API, host-bound secrets) | 4 MiB (`413` above) |
| Managed OAuth token-refresh body | 16 KiB |
| Git smart-HTTP push/fetch body | Streamed (no 4 MiB API cap) |
| HTTP response body | 256 MiB, streamed with byte-bounded redaction |
| URL path / query (transparent routes) | 2,048 bytes / 4,096 bytes |
| Admitted HTTP methods | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` |

### Examples

Stock agents and CLIs talk to their real provider hosts with no base-URL
override:

```sh
claude -p "summarize recent commits"
codex exec "run the test suite"
git clone https://github.com/OWNER/REPO.git
gh pr list
```

A host-bound application secret works with standard HTTP clients and SDKs:

```sh
cw secrets --cloud --project app set STRIPE_API_KEY --preset stripe
# Inside an environment created with --secrets app:
curl -sS -H "Authorization: Bearer $STRIPE_API_KEY" https://api.stripe.com/v1/balance
```

## Response handling

The proxy returns the upstream status, headers, and body stream (including SSE
without rewriting event framing). Hosted Sandboxes add a per-request
`codewire-request-id` header (random v4 UUID) and strip any client-supplied one.

Before bytes reach the environment, the broker enforces:

- **Redaction:** response headers and body streams are redacted for the injected
  credential's raw, JSON-escaped, percent-encoded, and base64 forms.
- **No compressed bypass:** the broker sends `Accept-Encoding: identity`
  upstream and refuses any response with a `Content-Encoding` other than
  `identity`, failing closed rather than passing unread compressed bytes.
- **Stripped headers:** framing and hop-by-hop headers (`host`, `content-length`,
  `connection`, `keep-alive`, `proxy-connection`, `te`, `trailer`,
  `transfer-encoding`, `upgrade`) and provider `Set-Cookie` headers are removed.

Redaction covers finite encodings only: arbitrary custom transforms (such as an
upstream hashing or reversing a reflected key) are not detected, and Git pack
objects are not unpacked for redaction.

## Profiles and scope

Storing a credential does not attach it to any environment. Group provider
identities into a **credential profile** with one identity per slot (`codex`,
`openai`, `anthropic`, `gemini`, `antigravity`, `ssh`; `claude` is a CLI alias
for `anthropic`). Every profile includes your account's GitHub connection; there
is no `github` slot.

```sh
cw credentials --cloud --profile work set anthropic work-anthropic
cw credentials --cloud --profile work set ssh work-ssh
cw credentials --cloud --profile work unset anthropic
cw credentials --cloud profiles default work
```

Select a profile at create (`--profile platform:work` or `--profile local:work`,
or `credentials.profile` in `codewire.yaml`). Your first profile becomes your
default; `cw create` without `--profile` uses it, and `--no-profile` uses none.

- **Local vs cloud placement:** a local VM can select `local:NAME` or
  `platform:NAME`; a hosted Sandbox selects `platform:NAME` only. Codewire never
  copies credentials between stores or silently falls back.
- **Precedence:** `--profile` overrides `credentials.profile` in `codewire.yaml`,
  which overrides your default profile. Within a profile, Codex uses `codex`,
  falling back to `openai`. For application secrets, `codewire.yaml` env vars
  win over personal (`--user`), then project environment (`--secrets NAME/ENV`),
  then project (`--secrets NAME`), then organization (`--org-secrets`).
- **Host-bound secrets:** bind a secret with `--host HOST` (up to 16 hosts per
  secret and 16 bound-secret hosts per environment) or `--preset stripe|linear|huggingface`.
  Adding a host, changing header/scheme/presentation, or switching to `--plain`
  requires re-entering the value. Two bindings (or a binding and a selected
  provider credential) cannot claim the same host (`bound_host_conflict`).

## How credentials reach an environment

Every managed process receives the same projection from one path: interactive
shells and terminal tabs, `cw exec`, `cw run`, SSH sessions, managed agents
(`claude`, `codex`, `agy`), and environment services.

| Change | When it takes effect | Restart needed? |
| --- | --- | --- |
| Rotate an API key or update a bound secret's value | Next request; running agents keep the same `cwp1_` placeholder | No |
| Revoke a credential or remove a bound host (`--remove-host`) | Next request (refused immediately) | No |
| Edit a personal profile (`set` / `unset`) | Hot-syncs into running environments; same-slot swaps keep `cwp1_`, `unset` returns `403 no_credential_selected` | No |
| Edit an organization profile | Environments stay pinned until explicitly rebound | Yes (`cw update`) |
| Switch profiles (`cw update --profile`) or add a bound host | Bound host set is fixed for the boot or Pod | Yes |
| Disconnect GitHub while running | Next `git` or `gh` call is refused; first connect applies on next start | No (disconnect) / Yes (first connect) |

## Security claims and limits

Every claim below reflects observed behaviour on intercepted environments:

- **No real value in the environment.** On local VMs (by default) and hosted
  Sandboxes with hosted interception enabled, real provider tokens and
  host-bound secrets never appear on disk, in environment variables, in process
  memory, in VM checkpoints, or in session logs—even for `root` or agents.
- **Fail-closed interception.** If the front door stops or cannot pair with the
  broker, intercepted hosts fail closed instead of falling back to direct egress.
- **Protected addresses are always blocked.** Loopback, private, link-local,
  cloud metadata (`169.254.169.254`), host addresses, and other Sandbox
  addresses are refused under every policy.
- **Certificate-pinning clients fail.** Clients that pin the upstream
  certificate—or ignore or override `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, and
  `CODEX_CA_CERTIFICATE`—fail TLS handshakes on intercepted hosts.
- **`locked` network policy.** `locked` blocks general outbound traffic, but
  selected model credentials still reach their own providers through the broker.
  Requests with your own key or no key are refused unless a rule allows the
  host. Host-bound secrets never widen the policy: the policy must allow the
  bound host on TCP 443.
- **GitHub route rules.** Codewire's GitHub connection follows the network
  policy: in a local VM, `git` and `gh` use it only when the policy allows
  **both** `github.com` and `api.github.com` (refused under `locked` or a policy
  missing either host). Only Git smart-HTTP fetch/push and specific `gh` API
  operations (including reading failed workflow logs without exposing signed
  redirect URLs) are admitted; requests outside that grammar—such as
  `gh run rerun` or Git LFS—are refused (`placeholder_outside_route`).
- **Deployments with hosted interception off.** Where hosted interception is
  disabled, hosted Sandboxes still use loopback routes and the direct-delivery
  exception for personal Codex and Claude sign-in access tokens, which are
  readable inside the Sandbox.
- **Placeholders are not egress mediation.** Use [Egress policies](@/networking/egress.md)
  to restrict where an environment can connect.

## Naming rules and reserved prefixes

- **Credential names:** unique per owner and **provider** (`anthropic`,
  `openai`, `github`, `ssh`, `google`), case-insensitively, per store (`--local`
  and `--cloud` are separate). Disambiguate shared names with `PROVIDER/NAME`
  (for example `anthropic/work`). Up to 256 bytes, no leading/trailing
  whitespace or control characters. New or renamed credentials cannot start with
  `anthropic/`, `openai/`, `github/`, `ssh/`, or `google/`.
- **Secret keys and projects:** secret keys match `[A-Za-z_][A-Za-z0-9_]*` (1–255
  bytes). Secret project and project-environment names start with a letter or
  digit and contain only letters, digits, `-`, `_`, and `.` (1–64 bytes).
- **Reserved placeholder and runtime prefixes:**
  - `cwp1_` — per-environment placeholder tag. A host-bound secret's `--prefix`
    (up to 16 chars of `[A-Za-z0-9_-]`) cannot contain `cwp1_`.
  - `codewire-managed` and `codewire-managed-no-refresh-token` — internal
    stand-in and managed OAuth refresh markers; refused outside their managed
    endpoints.
  - `CODEWIRE_*` — reserved for Codewire runtime environment variables (such as
    `CODEWIRE_MANAGED_CREDENTIAL_CLIENTS`).
- **Reserved bound-secret hosts:** host-bound secrets cannot name built-in
  provider hosts, local/internal domains (`localhost`, `*.local`, `*.internal`,
  `*.arpa`, `*.cluster.local`, `*.svc`), or the deployment's own service hosts.
