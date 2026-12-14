---
title: Config, flags & env vars
description: Global CLI flags, placement rules, where cw stores its files, and every environment variable cw reads.
updated: 2026-12-14
weight: 9
aliases: ["/cli/configuration", "/reference/cli/conventions", "/cli/conventions", "/reference/cli/environment-variables", "/cli/environment-variables"]
---

## Global flags & conventions

| Flag | Meaning |
| --- | --- |
| `--cloud`, `--local` | Target cloud or local placement/store (goes before or after the subcommand; never falls back) |
| `-s, --server NAME_OR_URL` | Target a saved server alias or explicit server URL for one invocation |
| `--member NAME` | Run a session command against a pinned trusted Linux host (conflicts with `--server`) |
| `--output json` | Machine-readable output; disables prompts, spinners, and colour |

- **Names & defaults:** environments match by name or ID; `session-<uuid>` matches by ID only; session commands default to `cw use`.
- **Secrets on stdin:** API keys and secrets are read from hidden prompts or stdin, never CLI arguments.
- **Help:** `cw --help` (everyday commands), `cw help --all` (every command), `cw help COMMAND`.

## Environment variables

| Variable | Effect |
| --- | --- |
| `CODEWIRE_API_URL`, `CODEWIRE_SERVER_URL`, `CODEWIRE_SERVER` | Target platform server (`--server` wins; then `CODEWIRE_API_URL`, `CODEWIRE_SERVER_URL`, `CODEWIRE_SERVER` (`NAME_OR_URL`), active saved server) |
| `CODEWIRE_API_KEY` | Organization `cw_` API key instead of browser sign-in |
| `CW_CONFIG_DIR` | Platform config directory (default `~/.config/cw`) |
| `CW_MESH_DATA_DIR` | Local state directory (default `~/.codewire`; must be absolute) |
| `CODEWIRE_MESH_URL`, `CODEWIRE_MESH_AUTH_TOKEN`, `CODEWIRE_MESH_NETWORK` | Explicit Mesh endpoint, bearer token, and default network |
| `XDG_DATA_HOME`, `XDG_BIN_HOME`, `SHELL` | Managed CLI install paths and shell completion |
| `NO_COLOR`, `CODEWIRE_REDUCED_MOTION`, `TERM=dumb`, `LC_ALL`/`LANG` | Output formatting and accessibility overrides |
| `CW_DEBUG_TAILNET`, `CW_SSH_TRANSPORT`, `CW_DERP_ONLY`, `CW_TAILNET_*` | Hosted SSH/tailnet transport diagnostics (`auto`\|`tailnet`\|`websocket`) |
| `CW_ENVIRONMENT`, `CW_SESSION_ID` | Exposed to managed conversations on trusted hosts |

## Files on disk

Run `cw config inspect --output json` to see resolved paths. Session records and logs live inside each environment, not on the host.

| Path | Contents |
| --- | --- |
| `~/.config/cw/config.json`, `credentials.json`, `servers.json`, `servers/<id>/` | Server URL, default org, platform sign-in, and additional named server logins |
| `~/.codewire/config.toml`, `current-environment.toml`, `network_selection.json` | Local Mesh config, `cw use` target, selected network |
| `~/.codewire/native-v1/`, `credentials-v1/` | Local VM disks/logs and local credential metadata (secrets live in Keychain/Secret Service) |
| `~/.cache/codewire/local-vmm-v1/` | Pinned local VM runtime |
| `~/.local/share/codewire/cli/` | Managed `cw` version store (`~/.local/bin/cw` links here) |
| `~/.ssh/config`, `~/.config/rex/` | Managed SSH and Rex plugin blocks (`cw setup ssh` / `cw setup rex`) |
