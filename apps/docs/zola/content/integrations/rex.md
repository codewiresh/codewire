---
title: Rex
description: Run a persistent Rex server inside any Codewire environment over SSH, or drive environments from Rex's command palette with the Codewire plugin.
updated: 2026-12-14
weight: 10
aliases: ["/access/rex"]
---

{{ tool_logo(name="rex") }}

[Rex](https://superlogical.com) is a terminal multiplexer with a command palette. The primary way to use it with Codewire is to **install a Rex server inside an environment** so your Rex sessions run in the VM and survive disconnects. You can also install the optional Codewire plugin to drive `cw` from Rex's local palette.

## Run a Rex server in an environment

Install Rex inside any cloud sandbox or local VM over [OpenSSH](@/access/ssh-and-vscode.md#openssh) (Rex forwards its [Unix socket](@/access/ssh-and-vscode.md#unix-sockets) automatically, with no port exposed):

```sh
cw create --cloud --name my-rex
cw setup ssh
rex server install ssh://cw-cloud-my-rex --label my-rex   # use cw-local-my-rex for local VMs
rex -S my-rex new work
rex -S my-rex ls
```

Cloud sandboxes and default local VMs run `systemd`, so the Rex server starts automatically on `cw start`. Custom non-systemd `--image` local VMs have no `systemd`; there, Rex starts the server automatically on your first `rex -S` connection.

## Install the Codewire plugin

Optionally, add Codewire actions (`cw shell`, `cw run`, `cw attach`, `cw msg`, `cw ports`, `cw vscode`) to your local Rex command palette:

```sh
cw setup rex                     # installs Lua plugin, checks & reloads Rex config
cw setup rex remove              # uninstalls cleanly
```

Open Rex's command palette and type **Codewire**. Actions target the environment selected with `cw use` (or call them from scripts/keybindings via `rex do codewire_exec 'command=npm test' env=my-app`). Attached panes report live session state to Rex via OSC 7501.
