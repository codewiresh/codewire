---
title: Access
description: CLI reference for cw run, exec, ls, attach, logs, send, wait, stop, and restart.
updated: 2026-12-16
weight: 3
aliases: ["/cli/sessions"]
---

Session commands default to the environment selected with `cw use`. `attach`, `send`, `wait`, `stop`, `restart`, and `logs` take `ENV` positionally or via `--in ENV` (not both) and `--session SESSION`. `cw run` always takes `--in ENV` because its positional is the agent/command.

## cw run

```sh
cw run [--in ENV] [OPTIONS] [--] COMMAND [ARG]...
cw run claude|codex|agy [--in ENV] [--name NAME] [-e KEY[=VALUE]]... [-- AGENT_ARG...]
cw run --in ENV --agent codex|claude|agy [--prompt TEXT] [--name NAME] [--parent SESSION] [--model M] [--effort E] --detach
```

Starts a durable session owned by the environment (survives disconnects; reconnect with `cw attach`). `cw` flags go before the command; `--` is optional unless forwarding flags that collide with `cw`. Bare `cw run` opens an interactive agent/environment picker (refused in scripts/JSON).

| Flag | Meaning |
| --- | --- |
| `--in ENV` | Target environment (defaults to `cw use`) |
| `--name NAME` | Unique session name (defaults to agent/command name) |
| `--parent SESSION` | Parent managed conversation in the same environment |
| `-w, --workdir DIR` | Working directory inside the environment |
| `-e, --env KEY[=VALUE]` | Pass env var (`KEY` alone reads from local env without exposing it in argv; not persisted across daemon restarts) |
| `-t, --tty`, `--no-tty` | Allocate PTY (default on at a terminal and for interactive agents) |
| `-d, --detach` | Launch in background without attaching |
| `-y, --yes` | Non-interactive: fail instead of opening a picker |
| `--agent codex\|claude\|agy\|noel` | Managed agent conversation (`noel` on trusted Linux hosts only; incompatible with `--tty` or a command) |
| `--prompt TEXT` | Initial prompt for a managed conversation |
| `--model M`, `--effort E` | Model and reasoning effort (`low`, `medium`, `high`, `xhigh`, `max`) |
| `-o, --output json` | Print JSON session metadata without attaching |

A foreground run streams output and returns when the command ends, keeping the session and its saved output. At a terminal, `cw` prints one dim line with the session's `cw logs` and `cw restart` commands and exits with the command's exit status; without a terminal (`--no-tty` or piped), a non-zero command exit fails the run. Detaching with `Ctrl+B d` leaves a running command in the background.

## cw exec

```sh
cw exec [--in ENV] [-w DIR] [-e KEY[=VALUE]]... [-t|--tty] [--] COMMAND [ARG]...
```

Runs a command once without creating a session, streams stdout/stderr/stdin, and exits with the command's exit status. Ctrl-C or disconnect stops the command. Use `-t` for interactive tools (`htop`, `vim`); use `cw run` for jobs that must survive disconnects.

## cw ls

```sh
cw ls [ENV] [--output json]      # alias: list
```

Without `ENV`, lists all environments ([Environments](@/reference/cli/environments.md)). With `ENV`, lists sessions with state, mode (`normal`/`managed`), parent, and command. `--session` accepts a name, full ID, or unique 8+ char ID prefix.

## cw attach

```sh
cw attach [ENV] [--session SESSION]
```

Attaches to a running or exited terminal session (auto-picks if only one exists; opens a picker at a terminal if several). Refused for managed conversations; use `cw msg`, `cw steer`, and `cw logs` instead.

| Keys | Action |
| --- | --- |
| `Ctrl+B d` | Detach (session keeps running) |
| `Ctrl+B h` / `Ctrl+B l` | Previous / next session in this environment |
| `Ctrl+B k` / `Ctrl+B j` | Previous / next environment |
| `Ctrl+B w` | Environment list |
| `Ctrl+B r` | Restart an exited session (in `cw attach`) |
| `Ctrl+B b` | Send a literal `Ctrl+B` |

## cw logs

```sh
cw logs [ENV] --session SESSION [-f|--follow] [-t|--tail N] [--raw]
cw logs ENV --setup [-f|--follow]
```

Prints saved session output (retained across disconnects and stops; `--raw` keeps ANSI codes) or setup logs (`--setup`: cloud provisioning and setup logs with optional `--follow`, or a local VM's bounded last 64 KiB `install_command`/`startup_script` output and exit status, including after a failed create).

## cw send

```sh
cw send [ENV] --session SESSION TEXT [--no-newline]
cw send [ENV] --session SESSION --key ctrl-c|ctrl-d|enter|escape|tab
```

Writes 1–65,536 bytes to a terminal session's stdin (acknowledges write only; refused for managed agents). For managed agents, use `cw msg` ([Agents](@/reference/cli/agents.md#cw-msg)).

## cw wait

```sh
cw wait [ENV] --session SESSION [--timeout 30m] [-o json]
cw wait --message MESSAGE_ID [--timeout 30m]
```

Succeeds only on observed exit `0` after cleanup and output drain (fails on non-zero exit, timeout, or unknown outcome). `--message` waits for a managed message's final reply.

## cw stop

```sh
cw stop ENV [-o json]                            # stop whole environment
cw stop [ENV] --session SESSION [--all] [-o json]
```

Stops one session (leaving siblings running); `--all` also stops child sessions without asking. Managed cloud sessions also accept `--cleanup-request-id UUID`.

## cw restart

```sh
cw restart ENV [-o json]                         # local VMs and hosts only
cw restart [ENV] --session SESSION [-o json]
```

Restarts a local environment, or restarts/resumes a retained session with its original identity. (`--request-id` and `--expected-launch-generation` are for `--member` control; see [Networking](@/reference/cli/networking.md).)
