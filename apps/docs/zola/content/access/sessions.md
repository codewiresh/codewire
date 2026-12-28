---
title: Terminal sessions
description: Run commands that outlive your terminal, attach and detach, stream logs, send input, and wait for exit in scripts.
updated: 2026-12-28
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

## Foreground runs

At a terminal, a foreground `cw run` streams output and returns when its command ends, with the command's exit status:

```sh
cw run app -- sh -c 'echo hi; exit 3'
```

```text
✓ Started session app/sh · local VM
  Detach: Ctrl-B, then d · Reconnect: cw --local attach app --session sh
hi
Exited with status 3 · Output: cw --local logs app --session sh · Restart: cw --local restart app --session sh
```

The session stays listed in `cw ls app` with its saved output. Attach to an exited session with `cw attach` to restart it interactively with `Ctrl+B r`.

## Attach and keyboard shortcuts

Attach to any running or exited session with `cw attach app --session dev`.

| Keys | Action |
| --- | --- |
| `Ctrl+B d` | Detach (session keeps running) |
| `Ctrl+B h` / `Ctrl+B l` | Previous / next session in this environment |
| `Ctrl+B k` / `Ctrl+B j` | Previous / next environment |
| `Ctrl+B w` | Show environment list |
| `Ctrl+B r` | Restart an exited session (in `cw attach`) |
| `Ctrl+B b` | Send a literal `Ctrl+B` |

## Send input without attaching

```sh
cw run --in app --name shell --tty --detach -- bash
cw send app --session shell 'echo hello from send'      # --no-newline or --key ctrl-c
cw logs app --session shell
```

You can also use `cw msg` with a terminal session. Text is written followed by Enter, or `--key` sends a single named key (`enter`, `escape`, `tab`, `up`, `down`, `left`, `right`, `ctrl-c`) with no Enter appended, which is useful for navigating an interactive menu in a detached session without attaching:

```sh
cw msg app --session menu --key down
cw msg app --session menu --key enter
```

For managed agent conversations (`--agent`), use `cw msg` with text instead of `cw send` or `--key`.

## Wait in scripts

Without a terminal (`--no-tty` or piped), a foreground `cw run` streams output and exits non-zero when the command fails. For detached sessions, use `cw wait`:

```sh
cw run --in app --name tests --no-tty --detach -- npm test
cw wait app --session tests --timeout 10m
```

`cw wait` succeeds only on exit code `0` after cleanup and output drain; timeouts or non-zero exits fail.

## Reliable CI & long-running jobs {#reliable-ci}

Use `cw exec` only for short, one-off commands. An ephemeral `cw exec` stream cannot reconnect after a network drop, and automatically replaying it is unsafe if the command may have mutated state.

For CI pipelines and long-running jobs that must survive disconnects, launch a detached durable session, wait for its exit status, and read its saved output:

```sh
cw run --in app --name ci --no-tty --detach -- npm test
cw wait app --session ci --timeout 15m
cw logs app --session ci
```

When scripting session mutations with `--output json`, distinguish transient startup preconditions from uncertain dispatch outcomes:

- `setup_not_ready` (`retryable: true`): environment setup is still finishing; check progress with `cw info app` and retry once ready.
- `session_outcome_uncertain` (`retryable: false`): contact was lost after dispatch; inspect existing sessions with `cw ls app` (and `cw logs app --session NAME`) before retrying so you do not start duplicate jobs.

## Process cleanup and background servers

- `cw stop app --session dev` stops the session and all child processes it spawned (SIGTERM, 2s grace, then kill).
- When a session's main command exits, leftover background jobs end with it (even under `nohup` or `disown`). Run servers in their own `cw run --detach` session, or start them with `setsid` (`setsid my-server > /tmp/server.log 2>&1 < /dev/null &`).
- `cw stop app` stops the whole environment; after `cw start app`, restart any session with `cw restart app --session NAME`.

## Browser terminal

The dashboard Sandbox page provides up to 8 browser terminal tabs backed by the same daemon session engine as `cw shell`.

## Related

- [CLI reference: Access](@/reference/cli/access.md)
- [Run and orchestrate](@/agents/run.md) for managed agent conversations.
