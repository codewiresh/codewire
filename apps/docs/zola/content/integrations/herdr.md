---
title: herdr
description: Manage Codewire VMs, cloud sandboxes, and durable coding-agent sessions as herdr tabs with live OSC 7501 status, fuzzy picking, and active-pane actions.
updated: 2026-12-21
weight: 12
aliases: ["/access/herdr"]
---

[herdr](https://herdr.dev) is a terminal workspace manager for coding agents.
`cw` integrates with herdr natively over **OSC 7501** (live `working`,
`blocked`, `done`, `error`, and `idle` status), **OSC 7577** (credential-free
restart-resume), and optional pane metadata enrichment (`$cw_env`,
`$cw_placement`, `$cw_session`), paired with the Codewire herdr plugin.

## Prerequisites

- herdr 0.9.0 or later, on Linux or macOS.
- `cw`, [installed](@/install.md); for cloud environments, `cw login`.

## Install the plugin

```sh
cw setup herdr
```

From a checkout of the Codewire repository, link the local plugin directory
instead:

```sh
cw setup herdr --link "$PWD/integrations/herdr"
```

Remove the plugin later with `cw setup herdr remove`.

## Live status and sidebar tokens

When `cw attach` or `cw run` runs inside a herdr pane (`HERDR_ENV=1`):

- `cw` keeps `--view auto` in pure `screen` mode so it never nests a sidebar
  inside herdr.
- Inner agent states (`claude`, `codex`, `agy`, or custom commands) bubble
  directly to herdr via OSC 7501, including `blocked` (`permission`,
  `question`, `auth`) attention states and cross-VM `codewire/inbox` alerts.
- `cw` publishes `$cw_env`, `$cw_placement` (`local`, `cloud`, `host`), and
  `$cw_session` metadata tokens to the pane so you can render them in herdr's
  `[ui.sidebar.agents] rows` config, and registers a credential-free
  `cw attach <env> --session <id> --view screen` resume command.

## Actions

| Action | What it does |
| --- | --- |
| `codewire.environments` | Opens `cw`'s fuzzy VM, Sessions & Attention picker (`cw ui --picker --emit-target`). Focuses an existing herdr tab if already attached, or opens a new `screen`-mode attach tab; wakes stopped VMs and creates new sessions inline |
| `codewire.new` | Runs `cw create`'s guided setup in a tab, then opens the picker |
| `codewire.shell` | Opens a shell in the environment `cw use` selected |
| `codewire.agent` | Opens Claude Code in the environment `cw use` selected |
| `codewire.codex` | Opens OpenAI Codex in the environment `cw use` selected |
| `codewire.agy` | Opens Antigravity (`agy`) in the environment `cw use` selected |
| `codewire.msg` | Sends a message (`cw msg`) to the Codewire session in the focused pane |
| `codewire.steer` | Sends a steering instruction (`cw steer`) to the agent in the focused pane |
| `codewire.interrupt` | Interrupts (`cw interrupt`) the running turn in the focused pane |
| `codewire.ports` | Lists forwarded ports (`cw ports`) for the focused pane's environment |
| `codewire.vscode` | Opens the focused pane's environment in VS Code (`cw vscode`) |
| `codewire.snapshot` | Creates a snapshot (`cw snapshot create`) of the focused pane's environment |
| `codewire.doctor` | Runs `cw doctor` beside the current pane |

Run an action with `herdr plugin action invoke codewire.environments`, or bind
it to a key in herdr's `config.toml`:

```toml
[[keys.command]]
key = "prefix+c"
type = "plugin_action"
command = "codewire.environments"
description = "Codewire environments & sessions"
```

Every shell, agent, and attach tab runs a durable
[terminal session](@/access/sessions.md) in the environment. Closing a tab or
losing the connection leaves the session running; pick it again from
`codewire.environments` or run `cw attach ENV --session SESSION` to reconnect.
Coding agents sign in with the environment's
[credential profile](@/secrets/credentials.md).

## Without the plugin

Every environment is an SSH host once you run
[`cw setup ssh`](@/access/ssh-and-vscode.md), so a herdr pane can reach one
directly:

```sh
ssh cw-cloud-my-app
```

## Troubleshooting

**"cw is not installed".** herdr's server may not have your shell's `PATH`.
The plugin also looks in `~/.local/bin`, `/usr/local/bin` and
`/opt/homebrew/bin`; install `cw` in one of them.

**A tab closes as soon as it opens.** A shell or agent that fails keeps its
tab open with the exit status; one that ends normally closes it. Run
`codewire.doctor` to check `cw`.
