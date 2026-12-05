---
title: Terminal sessions
description: Run commands that outlive your terminal, attach and detach, stream logs, send input, and wait for exit in scripts.
updated: 2026-12-05
weight: 1
aliases: ["/guides/sessions"]
---

A **session** is a process owned by the environment, not your terminal. It keeps running when you detach or close your laptop, and its output stays readable with `cw logs`.

```sh
cw run --in app --name dev --detach -- npm run dev      # background, named
cw ls app                                               # list sessions
cw logs app --session dev --follow                      # stream output
cw attach app --session dev                             # Ctrl-B, then d detaches
cw stop app --session dev                               # stop one session
cw restart app --session dev                            # restart with same ID & log history
```

Session names are unique per environment. Set a default environment with `cw use app` so subsequent commands can omit `--in app`.

## Attach and keyboard shortcuts

Attach to any running session with `cw attach app --session dev`.

| Keys | Action |
| --- | --- |
| `Ctrl+B d` | Detach (session keeps running) |
| `Ctrl+B h` / `Ctrl+B l` | Previous / next session in this environment |
| `Ctrl+B k` / `Ctrl+B j` | Previous / next environment |
| `Ctrl+B w` | Show environment list |
| `Ctrl+B r` | Restart an exited session |
| `Ctrl+B b` | Send a literal `Ctrl+B` |

## Send input without attaching

```sh
cw run --in app --name shell --tty --detach -- bash
cw send app --session shell 'echo hello from send'      # --no-newline or --key ctrl-c
cw logs app --session shell
```

For managed agent conversations (`--agent`), use `cw msg` instead of `cw send`.

## Wait in scripts

A foreground `cw run --no-tty` streams output and exits non-zero when the command fails. For detached sessions, use `cw wait`:

```sh
cw run --in app --name tests --no-tty --detach -- npm test
cw wait app --session tests --timeout 10m
```

`cw wait` succeeds only on exit code `0` after cleanup and output drain; timeouts or non-zero exits fail.

## Process cleanup and background servers

- `cw stop app --session dev` stops the session and all child processes it spawned (SIGTERM, 2s grace, then kill).
- When a session's main command exits, leftover background jobs end with it (even under `nohup` or `disown`). Run servers in their own `cw run --detach` session, or start them with `setsid` (`setsid my-server > /tmp/server.log 2>&1 < /dev/null &`).
- `cw stop app` stops the whole environment; after `cw start app`, restart any session with `cw restart app --session NAME`.

## Browser terminal

The dashboard Sandbox page provides up to 8 browser terminal tabs backed by the same daemon session engine as `cw shell`.

## Related

- [CLI reference: Access](@/reference/cli/access.md)
- [Run and orchestrate](@/agents/run.md) for managed agent conversations.
