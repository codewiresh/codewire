---
title: Documentation for agents
description: Every page as Markdown, an index in llms.txt and the whole documentation in llms-full.txt, for agents and other tools that read text.
updated: 2026-12-28
weight: 9
---

The documentation is published as Markdown as well as HTML, so an agent can
read it without parsing a web page.

| URL | Contents |
| --- | --- |
| [/docs/llms-full.txt](/docs/llms-full.txt) | Every page, in sidebar order, in one Markdown file |
| [/docs/llms.txt](/docs/llms.txt) | An index: every page's title, Markdown URL and one-line description, grouped by section |
| A page's URL plus `.md` | That page as Markdown, for example [/docs/access/ports.md](/docs/access/ports.md); this overview is [/docs/index.md](/docs/index.md) |
| `/openapi.json` | Self-describing OpenAPI 3.1 specification for Codewire's public APIs |
| `/.well-known/api-catalog` | RFC 9727 API catalog linkset |
| `/sitemap.xml` | XML sitemap with `lastmod` dates for all public and documentation pages |
| `/mcp` | Hosted Streamable HTTP [MCP server](@/reference/mcp.md) (`/.well-known/oauth-protected-resource/mcp`, `/.well-known/mcp/server-card.json`) |

`/llms.txt` and `/llms-full.txt` at the root of `codewire.sh` serve the same
two files. Markdown is sent as `text/markdown` and the two text files as
`text/plain`, both UTF-8.

Each Markdown page starts with its title, its one-line description and a
`Source:` line with the HTML page's URL. Links to other pages point at their
Markdown copies. Every HTML page also names its copy in a
`<link rel="alternate" type="text/markdown">` element.

## Give an agent the docs

Most agents can fetch a URL. Tell yours to read the whole documentation first:

```text
Read https://codewire.sh/docs/llms-full.txt before using cw.
```

For a smaller context, point it at
[/docs/llms.txt](/docs/llms.txt) and let it fetch only the pages it needs.

## The CLI describes itself

An agent driving `cw` can also ask the CLI:

```sh
cw help --all              # every command
cw help create             # one command, with every flag
cw ls --output json        # machine output that never prompts
```

See [Conventions](@/reference/cli/configuration.md) for JSON output and how secret
values are read.

## Private sandbox-to-sandbox communication

Sandboxes and local VMs can communicate privately with zero public exposure
using two built-in primitives:

| Use case | Primitive | Commands | Exposure |
| --- | --- | --- | --- |
| Private TCP, HTTP, WebSocket, or database traffic between sandboxes or local VMs | [Codewire Mesh](@/agents/mesh.md) | `cw network create`, `cw create --network cloud:NET`, `cw ports ENV --publish PORT`, `cw network connect NODE PORT` | Private to members of the same Mesh |
| Private agent-to-agent messages, status handoffs, and durable waits | [Messages & inbox](@/agents/run.md) | `cw msg`, `cw report`, `cw inbox`, `cw wait --message` / `cw wait --inbox` | Private to your organization control plane |

```sh
# Private service-to-service TCP/HTTP over Mesh (no public preview URL)
cw --cloud network create team --org ORG_ID
cw --cloud create --name api --image workspace --network cloud:team
cw ports api --publish 8000 --access creator
printf 'GET / HTTP/1.0\r\n\r\n' | cw network connect api 8000

# Private agent-to-agent messaging and durable handoffs
cw msg worker --session impl 'Run the integration suite.' --output json
cw wait --message "$MESSAGE_ID" --timeout 10m
cw report coordinator --status done 'Integration suite passed.'
cw wait --inbox coordinator --timeout 10m
```

## Self-serve onboarding and free tier

- **Local VMs ($0 forever, no account):** Install `cw` and run `cw create --local` on Linux or Apple Silicon macOS with no sign-up or credit card.
- **Cloud free credit (no card up front):** Self-serve sign-up at `https://codewire.sh/signup` creates an active Pay-as-you-go organization with **$3 free compute credit** immediately (plus **$20 bonus compute credit** when adding a payment card). Stopped sandboxes cost $0.
- **Self-serve API keys:** Create scoped organization API keys (`cw_...`) via `cw api-keys create`, the dashboard, or `POST /codewire.v1.ApiKeyService/CreateApiKey`.

## API versioning, deprecation, and rate limits

- **Versioning:** Control-plane Connect-RPC services are versioned in the URL path by major package version (`/codewire.v1.<Service>/<Method>`) and HTTP transport routes under `/api/v1/...`. API responses echo `Codewire-API-Version: v1`, and clients may pass the optional `Codewire-API-Version` request header.
- **Deprecation policy:** Deprecated endpoints return RFC 9745 `Deprecation` and RFC 8594 `Sunset` headers together with a `Link: <...>; rel="deprecation"` header at least 90 days before removal, and are announced at `/updates`.
- **Rate-limit headers:** API responses include IETF `RateLimit-Policy` (`"<policy>";q=<quota>;w=<window>`) and `RateLimit` (`"<policy>";r=<remaining>;t=<reset>`) headers (`draft-ietf-httpapi-ratelimit-headers`). HTTP `429 Too Many Requests` responses also include `Retry-After` (delta-seconds) and a structured JSON error body (`code`, `message`, `hint`).
